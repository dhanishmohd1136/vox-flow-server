from io import BytesIO

import pytest
from botocore.stub import Stubber

from app.core.config import Settings
from app.services.tigris import DocumentStorageUnavailable, TigrisDocumentStorage

BUCKET = "synthetic-private-fixture"
KEY = "tenants/synthetic/knowledge/documents/synthetic/fixture"
BUCKET_PARAMS = {"Bucket": BUCKET}
PRIVATE_ACL = {"Grants": [{"Grantee": {"Type": "CanonicalUser"}, "Permission": "FULL_CONTROL"}]}


@pytest.fixture
def storage():
    """Create a boto3 adapter with synthetic explicit credentials and no network."""
    adapter = TigrisDocumentStorage(
        Settings(
            aws_endpoint_url_s3="https://t3.storage.dev",
            aws_region="auto",
            aws_access_key_id="synthetic-access-key",
            aws_secret_access_key="synthetic-secret-key",
            tigris_bucket=BUCKET,
        ),
    )
    try:
        yield adapter
    finally:
        adapter.close()


def test_tigris_sends_conditional_put_and_exact_version_delete(storage):
    """Check the real SDK operation shape, attachment treatment and versioned cleanup."""
    body = BytesIO(b"hello")
    with Stubber(storage.client) as stub:
        stub.add_response("get_bucket_acl", PRIVATE_ACL, BUCKET_PARAMS)
        stub.add_client_error("get_bucket_policy_status", "NoSuchBucketPolicy", expected_params=BUCKET_PARAMS)
        stub.add_response(
            "put_object",
            {"VersionId": "synthetic-version"},
            {
                "Bucket": BUCKET, "Key": KEY, "Body": body, "ContentType": "text/plain",
                "ContentLength": 5, "ContentDisposition": "attachment", "IfNoneMatch": "*",
            },
        )
        stub.add_response("delete_object", {}, {"Bucket": BUCKET, "Key": KEY, "VersionId": "synthetic-version"})
        version = storage.put(KEY, body, "text/plain", 5)
        storage.delete(KEY, version)
        stub.assert_no_pending_responses()


def test_tigris_denies_a_public_bucket_before_upload(storage):
    """Fail closed if the configured bucket reports a public access policy."""
    with Stubber(storage.client) as stub:
        stub.add_response("get_bucket_acl", PRIVATE_ACL, BUCKET_PARAMS)
        stub.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": True}}, BUCKET_PARAMS)
        with pytest.raises(DocumentStorageUnavailable, match="Document storage is unavailable") as failure:
            storage.put(KEY, BytesIO(b"hello"), "text/plain", 5)
        assert failure.value.uncertain is False
        stub.assert_no_pending_responses()


def test_tigris_rejects_a_failed_acl_check_even_without_policy(storage):
    """Only the policy status request may use the no-policy response."""
    with Stubber(storage.client) as stub:
        stub.add_client_error("get_bucket_acl", "NoSuchBucketPolicy", expected_params=BUCKET_PARAMS)
        with pytest.raises(DocumentStorageUnavailable) as failure:
            storage.put(KEY, BytesIO(b"hello"), "text/plain", 5)
        assert failure.value.uncertain is False
        stub.assert_no_pending_responses()


@pytest.mark.parametrize("http_status,error_code,uncertain", [(412, "PreconditionFailed", False), (503, "SlowDown", True)])
def test_tigris_distinguishes_rejected_and_uncertain_put(storage, http_status, error_code, uncertain):
    """Classify a refused conditional write separately from an uncertain provider failure."""
    with Stubber(storage.client) as stub:
        stub.add_response("get_bucket_acl", PRIVATE_ACL, BUCKET_PARAMS)
        stub.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": False}}, BUCKET_PARAMS)
        stub.add_client_error("put_object", error_code, http_status_code=http_status)
        with pytest.raises(DocumentStorageUnavailable) as failure:
            storage.put(KEY, BytesIO(b"hello"), "text/plain", 5)
        assert failure.value.uncertain is uncertain
        stub.assert_no_pending_responses()
