# Evidence vault verification

![Synthetic archive retrieved and validated locally](relief-vault.png)

## What ran

- Real [AWS Powertools for Lambda Python validation](https://docs.aws.amazon.com/powertools/python/latest/utilities/validation/) 3.42.1 ran inside FastAPI. This open-source library needs no Lambda deployment. [The vault](../backend/app/vault.py) validates a closed JSON schema on write and read. An unexpected private field fails the test's validation check.
- Real browser, FastAPI, four agents and SQLite. The Playwright workflow saved and reloaded a changed unit cost, restored the original estimate, archived and read a report, opened evidence, made simulated decisions, tested stale approval blocking and triggered reinvestigation. Screenshots were captured from the isolated demo.
- Local Botocore Stubber with Boto3 1.45.5. The test rejects missing configuration and insufficient public access blocking, checks encrypted conditional PUT parameters and reads a stubbed GET body. No S3 requests were sent to AWS. This does not verify IAM, real bucket behavior or cloud connectivity.

Run from the repository root in the activated environment.

```sh
python -m pytest backend/tests/test_relief.py -v
python -m pytest backend/tests -q
cd frontend
npx tsc -b
npm run build
npm run test:e2e
```

The local run passed 85 backend tests with one Starlette test client deprecation warning. TypeScript and Vite passed. One complete Chromium scenario passed. The first demo regression now explicitly approves through the analyst endpoint and checks that loading the demo again makes no decision.

## Data boundary

Only the dedicated HopeWinter incident with the original synthetic events, transactions and matching synthetic evidence references can be exported. Added records make it ineligible. Stored fields include severity, score, specialist counts, potential exposure, price alternatives and evidence IDs with event or transaction types. Raw descriptions, analyst details, campaign free text, beneficiary counts, network addresses and metadata are excluded. A SHA-256 digest in SQLite detects mismatched bytes on retrieval. This is not an independently tamper-proof audit system.

SQLite keeps the latest snapshot or object pointer per incident and mode. Repeated S3 exports create distinct objects. Earlier S3 objects remain subject to operator retention controls. The UI retrieves only the latest pointer. A historical snapshot can differ from the current plan.

## Optional S3 configuration for an authorized operator

Leave `SENTINELX_VAULT` unset for local storage. Never expose this unauthenticated prototype to untrusted networks. Use synthetic data only. No bucket or account was provisioned. An operator must approve costs and configure a dedicated existing private bucket before a live test.

| Server-side setting | Meaning |
| --- | --- |
| SENTINELX_VAULT | Set to s3 only for an authorized run |
| SENTINELX_S3_BUCKET | Existing private bucket name |
| SENTINELX_S3_OWNER | Expected twelve-digit bucket owner |
| AWS_REGION | Bucket region |

Use a short-lived role through the standard SDK credential chain. Never put credentials in frontend variables, code, recordings or repository files. Allow only `s3:GetBucketPublicAccessBlock` on the bucket and `s3:PutObject` and `s3:GetObject` on its `wintershield/synthetic/*` prefix. Restrict access to the designated role, require TLS and keep all four bucket public access blocks enabled. The adapter checks those blocks, specifies the expected owner, requests SSE-S3, and writes a unique key with a conditional create. An incompatible encryption policy or access failure must be resolved by the operator. No silent fallback to SQLite occurs when S3 is selected.

For later authorized verification, archive a clean demo, confirm the S3 write and encryption in the designated account, retrieve the same snapshot through the UI and verify its digest. Record only redacted evidence. Follow [AWS S3 security guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html).
