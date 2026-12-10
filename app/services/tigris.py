from typing import BinaryIO

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.config import Settings


class DocumentStorageUnavailable(Exception):
    """Signal that a private object operation could not complete.

    Attributes:
        uncertain: Whether the storage service may have accepted the write.
    """

    def __init__(self, *, uncertain: bool = False) -> None:
        """Record whether an attempted object write requires reconciliation.

        Args:
            uncertain: The write may have completed despite the error.
        """
        super().__init__("Document storage is unavailable")
        self.uncertain = uncertain


class TigrisDocumentStorage:
    """Store private original documents through Tigris' S3-compatible API."""

    def __init__(self, settings: Settings) -> None:
        """Initialize the S3 client using explicit, server-only credentials.

        Args:
            settings: Service origin, signing settings, credentials and bucket.

        Raises:
            ValueError: The bucket or explicit credentials are missing.
        """
        access_key = settings.aws_access_key_id
        secret_key = settings.aws_secret_access_key
        if not settings.tigris_bucket or not access_key or not secret_key:
            raise ValueError("Tigris bucket and credentials are required")

        self.bucket = settings.tigris_bucket
        self.client = boto3.client(
            "s3",
            aws_access_key_id=access_key.get_secret_value(),
            aws_secret_access_key=secret_key.get_secret_value(),
            endpoint_url=settings.aws_endpoint_url_s3,
            region_name=settings.aws_region,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                connect_timeout=3,
                read_timeout=15,
                # A retry could turn an uncertain successful PUT into a 412.
                retries={"total_max_attempts": 1},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def require_private_bucket(self) -> None:
        """Check the bucket's access controls before accepting an original.

        Raises:
            DocumentStorageUnavailable: Anonymous or public grants exist or
                the relevant bucket permissions cannot be verified.
        """
        try:
            acl = self.client.get_bucket_acl(Bucket=self.bucket)
        except (ClientError, BotoCoreError):
            raise DocumentStorageUnavailable from None
        if not acl.get("Grants"):
            raise DocumentStorageUnavailable
        for grant in acl["Grants"]:
            if grant.get("Grantee", {}).get("Type") != "CanonicalUser":
                raise DocumentStorageUnavailable

        try:
            policy = self.client.get_bucket_policy_status(Bucket=self.bucket)
            if policy.get("PolicyStatus", {}).get("IsPublic") is not False:
                raise DocumentStorageUnavailable
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
                raise DocumentStorageUnavailable from None
        except BotoCoreError:
            raise DocumentStorageUnavailable from None

    def put(self, key: str, file: BinaryIO, content_type: str, size: int) -> str | None:
        """Create an original only when the assigned key is still unused.

        Args:
            key: Server-assigned tenant and attempt key.
            file: Validated, rewound file opened in binary mode.
            content_type: Canonical media type from the upload allowlist.
            size: Verified number of bytes in the original.

        Returns:
            The object version if the bucket uses versioning.

        Raises:
            DocumentStorageUnavailable: Privacy verification or upload failed.
        """
        self.require_private_bucket()
        try:
            result = self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=file,
                ContentType=content_type,
                ContentLength=size,
                ContentDisposition="attachment",
                IfNoneMatch="*",
            )
        except ClientError as error:
            status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            uncertain = status in (0, 408) or status >= 500
            raise DocumentStorageUnavailable(uncertain=uncertain) from None
        except BotoCoreError:
            raise DocumentStorageUnavailable(uncertain=True) from None
        return result.get("VersionId")

    def delete(self, key: str, version_id: str | None = None) -> None:
        """Remove the original written by this upload attempt.

        Args:
            key: Server-assigned key for the current upload attempt.
            version_id: Exact stored version returned by a successful PUT.

        Raises:
            DocumentStorageUnavailable: The service did not confirm removal.
        """
        try:
            if version_id is None:
                self.client.delete_object(Bucket=self.bucket, Key=key)
            else:
                self.client.delete_object(Bucket=self.bucket, Key=key, VersionId=version_id)
        except (BotoCoreError, ClientError):
            raise DocumentStorageUnavailable from None

    def close(self) -> None:
        """Release the shared S3 client's HTTP connections."""
        self.client.close()


def configure_document_storage(settings: Settings) -> TigrisDocumentStorage | None:
    """Create the storage adapter when its required settings are present.

    Args:
        settings: Validated server environment.

    Returns:
        The configured adapter, or None to leave upload unavailable.
    """
    if not settings.tigris_bucket or not settings.aws_access_key_id or not settings.aws_secret_access_key:
        return None
    return TigrisDocumentStorage(settings)
