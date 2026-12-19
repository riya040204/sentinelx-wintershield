import pytest
from fastapi.testclient import TestClient
from app.db import Database
from app import vault

BASE = "/api/v1/incidents/HOPEWINTER-001"


@pytest.fixture
def client(tmp_path, monkeypatch):
    import app.main as main
    db = Database(tmp_path / "winter.db")
    db.init()
    monkeypatch.setattr(main, "db", db)
    monkeypatch.setenv("SENTINELX_VAULT", "local")
    client = TestClient(main.app)
    assert client.post("/api/v1/demo/hope-winter/initialize").is_success
    return client


def test_plan(client):
    url = BASE + "/relief"
    result = client.get(url).json()
    assert result["equivalents"] == [60, 40, 80]
    plan = result["plan"]
    plan["items"][0]["unit_cost"] = "23.99"
    assert client.put(url, json=plan).json()["equivalents"][0] == 50
    client.post("/api/v1/demo/hope-winter/initialize")
    assert client.get(url).json()["plan"] == plan
    plan["currency"] = "INR"
    assert not client.put(url, json=plan).json()["equivalents"]
    plan["items"][0]["unit_cost"] = 0
    assert client.put(url, json=plan).status_code == 422


def test_local_archive(client):
    url = BASE + "/archive"
    assert client.get(url).status_code == 404
    result = client.post(url)
    assert result.status_code == 200, result.text
    snapshot = client.get(url).json()
    assert len(snapshot["evidence"]) == 11
    assert snapshot["impact"]["potential_exposure"] == 1200
    assert "metadata" not in str(snapshot)
    from aws_lambda_powertools.utilities.validation.exceptions import SchemaValidationError
    with pytest.raises(SchemaValidationError):
        vault.validate(event={**snapshot, "private_notes": "forbidden"}, schema=vault.SCHEMA)
    client.post(BASE + "/events", json={"auto_investigate": False, "events": [
        {"event_id": "NEW", "event_type": "login_failed"}]})
    assert not client.get(BASE + "/relief").json()["equivalents"]
    assert client.post(url).status_code == 409


def test_s3_stub(client, monkeypatch):
    import boto3
    from botocore.stub import Stubber, ANY
    from io import BytesIO
    url = BASE + "/archive"
    client.post(url)
    import app.main as main
    with main.db.session() as conn:
        body = conn.execute("SELECT payload FROM relief_archives").fetchone()[0]
    monkeypatch.setenv("SENTINELX_VAULT", "s3")
    monkeypatch.delenv("SENTINELX_S3_OWNER", raising=False)
    assert client.post(url).status_code == 503
    monkeypatch.setenv("SENTINELX_S3_OWNER", "123456789012")
    monkeypatch.setenv("SENTINELX_S3_BUCKET", "test-bucket")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    sdk = boto3.client("s3", region_name="us-east-1", aws_access_key_id="stub", aws_secret_access_key="stub")
    monkeypatch.setattr(vault.boto3, "client", lambda *args, **kwargs: sdk)
    params = dict(Bucket="test-bucket", ExpectedBucketOwner="123456789012", Key=ANY)
    with Stubber(sdk) as stub:
        def private_bucket():
            stub.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True}}, {"Bucket": "test-bucket", "ExpectedBucketOwner": "123456789012"})
        stub.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": False}})
        assert client.post(url).status_code == 503
        private_bucket()
        stub.add_response("put_object", {}, dict(**params, Body=body, ContentType="application/json",
                                                IfNoneMatch="*", ServerSideEncryption="AES256"))
        private_bucket()
        stub.add_response("get_object", {"Body": BytesIO(body)}, params)
        assert client.post(url).json()["storage"] == "S3"
        assert client.get(url).json()["synthetic"]
        stub.assert_no_pending_responses()
