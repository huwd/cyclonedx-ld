# Experiment 0004: a CBOM of an AWS account, from CryptaMap's mock

[CryptaMap](https://github.com/aws-samples/sample-CryptaMap) is sample code in AWS's `aws-samples` organisation.
It inventories the cryptography in an AWS account or organisation with read-only API calls, and writes a CycloneDX 1.7 Cryptography Bill of Materials (CBOM).
On 30 November 2026 it was the only tool found that turns a whole AWS account into a CBOM.

This experiment runs CryptaMap's mock mode, which invents an account instead of calling AWS, to answer:

- is its CBOM valid CycloneDX, and can it become CycloneDX 2.0?
- how does it identify the AWS resource behind each asset, and could the graph join those to other sources, such as AWS Config or CloudFormation?
- does it record which key protects which resource?
- what reaches the graph through experiment 0001's CycloneDX adaptor?

It ran on 30 November 2026, with CryptaMap at commit `2edb0c4` from 8 July 2026, built with this flake's Go, with `--mock --mock-scale 10` for one region, and with AWS credentials and the instance metadata service turned off.
Where the mock can't answer a question, because it generates its own data, the answer comes from CryptaMap's scanner source code instead, and says so.

## Findings

- **The CBOM is valid CycloneDX 1.7.**
  It passes the official 1.7 schema.
  For one region, it lists about 1,000 components, all of type `cryptographic-asset`: algorithms, protocols and certificates.
  990 are one for each resource and aspect that 99 scanners cover, and the rest are marked `cryptamap:synthetic`.
- **The resource is only in CryptaMap's own properties.**
  Each asset names its AWS resource in `cryptamap:resourceArn`, `cryptamap:resourceType`, `cryptamap:resourceId`, `cryptamap:region` and `cryptamap:accountId`, not in any CycloneDX field.
  Its `bom-ref` is a hash of the ARN.
- **Most of its ARNs aren't AWS ARNs.**
  The mock writes `arn:aws:s3:us-east-1:001796072911:AWS::S3::Bucket/bucket-0`, where a real bucket's ARN is `arn:aws:s3:::bucket-0`.
  The real scanners do the same: in the source, 119 calls in 96 files build this form, `arn:aws:<scanner>:<region>:<account>:<CloudFormation type>/<id>`, and 3 pass a real ARN, for S3, WorkSpaces Web and CloudFront.
  So the graph can't join CryptaMap's assets to other sources by ARN.
  The resource type, which is the CloudFormation type, and the resource ID can serve instead: AWS Config identifies resources by the same pair.
- **One resource can appear as several, unrelated assets.**
  In the source, the `kms_spec` and `kms_rotation` scanners describe the same KMS key with different ARNs, `arn:aws:kms_spec:…` and `arn:aws:kms_rotation:…`, and so different `bom-ref`s.
  Only the resource type and ID show that they're one key.
  The mock can't show this, because it invents different keys for each scanner.
- **No asset says which key protects it.**
  The CBOM has no dependencies or other relationships.
  In the source, some scanners, including S3's, Athena's and AWS Backup's, record the protecting KMS key as a property, such as `kmsMasterKeyId`; the mock generates none.
  An adaptor could turn those properties into relationships, once key IDs, aliases and ARNs can be matched to each other.
- **CycloneDX 2.0 loses the elliptic curves.**
  Converting to 2.0 with `cdxgen-convert --fail-on-loss` drops `algorithmProperties.curve` from 42 assets.
  CycloneDX 1.7 deprecates `curve` in favour of `ellipticCurve`, CryptaMap uses `curve`, and the converter doesn't translate one to the other.
- **The graph gets all of it, but understands none of it.**
  The adaptor loads about 54,400 quads, and every cryptographic term lands in the placeholder CycloneDX namespace, because SPDX 3, the base vocabulary, has no cryptography terms.
  References between assets, such as a certificate's `signatureAlgorithmRef`, arrive as text, not links, and validity dates as text, not dates.
  A question such as "which KMS keys aren't quantum-safe?" works, in `queries/posture.rq`, but needs a pattern for every CryptaMap property it uses.
- **The mock is random.**
  CryptaMap's mock generator takes a seed, but the command line seeds it from the clock, so counts such as postures differ between runs.
  The structure above doesn't.
  Some generated values are inconsistent, such as an ECDSA P-256 certificate issued by "Amazon RSA 2048 M01", so the mock tests shape, not realism.

## What this suggests

These are inputs for decisions, not decisions.

- A CryptaMap adaptor needs more than the CycloneDX adaptor: it should lift CryptaMap's properties into real terms, identify resources by resource type and ID rather than by CryptaMap's ARN, merge assets that describe the same resource, and turn protecting-key properties into relationships.
- The project needs its own cryptography vocabulary, or an existing one to align to, because SPDX 3 has none.
  CycloneDX's CBOM terms are a starting point.
- Two upstream changes would help everyone using CryptaMap: real ARNs from every scanner, and `ellipticCurve` instead of the deprecated `curve`.
  A `--mock-seed` option would make its mock reproducible.
- Identity for infrastructure has the same two levels found for packages: the declared resource, here a CloudFormation type and ID, and what exists, here an ARN.
- A real scan of one account would test what the mock can't: real ARNs, a key described by several scanners, and protecting-key properties.

## Run it

```bash
just experiment-0004
```

It needs the network, to clone CryptaMap and download its Go modules, and takes about a minute.
It never calls AWS.

## What's here

| File | What it does |
| --- | --- |
| `run.sh` | builds CryptaMap at the pinned commit, runs its mock, validates and converts the CBOM, loads it, and runs the queries |
| `queries/posture.rq` | CryptaMap's posture for KMS keys, S3 buckets and ACM certificates |
