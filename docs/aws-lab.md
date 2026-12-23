# AWS Lab (Terraform)

A small, disposable AWS environment that produces **real** CloudTrail telemetry and **real** misconfigurations, so CloudSOC can be shown working end to end on live data rather than synthetic samples. It is created with Terraform, exercised by a scenario script, checked, and destroyed the same day.

Code: `infra/terraform/` (the lab), `backend/app/lab/scenarios.py` (activity generator), `backend/app/posture_collect.py` (live posture snapshot).

## What Terraform creates

| File | Resources | Purpose |
|---|---|---|
| `logging.tf` | A multi-region CloudTrail trail; a private, encrypted S3 bucket with a policy allowing only the lab's trails to write to it, TLS-only access, and logs expiring after 7 days | The telemetry source CloudSOC reads |
| `reader.tf` | `cloudsoc-lab-reader` role with two read-only inline policies | What CloudSOC runs as (see [aws-ingestion.md](aws-ingestion.md)) |
| `scenarios.tf` | A second, single-region **target trail** for the tampering scenario; the `cloudsoc-lab-denied` role (no permissions); a VPC with no internet gateway; a security group allowing SSH from `0.0.0.0/0`; a bucket with Block Public Access off and no policy | Targets that should trigger detections and posture findings, but expose nothing |

Every resource is tagged `Project=cloudsoc-lab` and `ManagedBy=terraform`.

### Why Terraform (Infrastructure as Code)

- **Declarative.** The `.tf` files describe the *desired* end state. `terraform plan` diffs it against reality, and `apply` makes only the changes needed.
- **Reviewable and repeatable.** The lab lives in Git like code. Anyone can recreate exactly the same environment, and code review catches a public bucket before it exists.
- **Clean teardown.** Terraform records everything it created in its **state** file, so `terraform destroy` removes exactly that and nothing else. Hand-clicked resources get forgotten and keep billing.
- **Pinned.** The AWS provider is pinned to `6.72.0`, and its checksums are in `.terraform.lock.hcl` (committed). State is local and gitignored, because state files can contain sensitive values.
- **Alternatives.** CloudFormation and CDK are AWS-only, and Pulumi uses general-purpose languages. Terraform is the most widely used multi-cloud option.

## Runbook

The commands below use `REGION`. On a standard account, use `us-east-1`. On a newer **Free plan** account, AWS blocks every region except the one assigned to your project (for example `us-east-2`), with an explicit deny in a service control policy. Use that region; everything still works, as the run below shows.

### 0. Prerequisites (one-time)

- **An AWS account you control.**
- **CLI credentials with admin rights.** Use one of:
  - `aws login --profile cloudsoc-admin --region $REGION` (AWS CLI 2.32+), which reuses your console sign-in, works for any account type, and needs no extra setup;
  - an IAM Identity Center profile (`aws configure sso`).
- **A boto3-readable profile.** If you used `aws login`, boto3 can only read its credentials with the extra `botocore[crt]` package. Instead, add a profile that asks the CLI for them:

  ```bash
  aws configure set credential_process \
    "aws configure export-credentials --profile cloudsoc-admin --format process" --profile cloudsoc-lab-admin
  aws configure set region $REGION --profile cloudsoc-lab-admin
  ```

- **Tools:** the AWS CLI, plus Terraform 1.17.x. Install with `brew install awscli hashicorp/tap/terraform`, or run the pinned `hashicorp/terraform:1.17.1` Docker image with temporary credentials from `aws configure export-credentials --format env-no-export`.

### 1. Create the lab (about 1 minute)

```bash
cd infra/terraform
export AWS_PROFILE=cloudsoc-admin TF_VAR_region=$REGION
terraform init                  # downloads the pinned provider, verifies its checksums
terraform plan -out lab.tfplan  # review: 17 resources to add, 0 to change or destroy
terraform apply lab.tfplan
terraform output                # names and ARNs used below
```

Create the read-only profile CloudSOC uses. It assumes the reader role, so CloudSOC reads through a **temporary, read-only role session** instead of your admin credentials:

```bash
aws configure set role_arn "$(terraform output -raw reader_role_arn)" --profile cloudsoc-reader
aws configure set source_profile cloudsoc-lab-admin --profile cloudsoc-reader   # or your SSO profile
aws configure set region $REGION --profile cloudsoc-reader
aws sts get-caller-identity --profile cloudsoc-reader   # expect assumed-role/cloudsoc-lab-reader
```

### 2. Generate activity

```bash
cd backend
tfo() { terraform -chdir=../infra/terraform output -raw "$1"; }   # a function: zsh does not split $VARS
python -m app.lab.scenarios --profile cloudsoc-lab-admin --region $REGION \
    --account-id "$(tfo account_id)" --denied-role-arn "$(tfo denied_role_arn)"
```

| Scenario (in run order) | What it does | Undone by |
|---|---|---|
| `iam-persistence` | Creates `cloudsoc-lab-scenario-user`, attaches then detaches AdministratorAccess, creates then deletes an access key | Deleting the user (always, even on failure) |
| `failed-call-burst` | Assumes the no-permission role and makes 6 calls across IAM, S3, EC2, Lambda, DynamoDB, and KMS | Nothing to undo: everything is denied |
| `logging-tampering` | `StopLogging` on the **target trail**, then `StartLogging`; `DeleteTrail` on a trail name that doesn't exist | Restarting immediately; the delete can't succeed |

**Why a separate target trail.** A trail can't be relied on to record its own sabotage. In the first live run, the scenario stopped the monitoring trail itself. The trail never delivered its own `StopLogging` call. It also dropped events still in its delivery pipeline, from a few seconds *before* the stop until logging resumed, including `AttachUserPolicy` and most of the denied burst. CloudTrail's Event history still had all of them, because it doesn't depend on any trail. So the scenario now stops a second trail while the monitoring trail watches, the way an organization trail or GuardDuty watches accounts in production. It also runs last.

**Guards.** The script refuses to run (exit 5) if:
- the credentials belong to an account other than `--account-id`;
- the target trail isn't tagged `Project=cloudsoc-lab`, or *is* the monitoring trail;
- the role isn't the lab's denied role.

The secret of the temporary access key is never read or logged.

### 3. Ingest, detect, and scan posture (wait 5–15 minutes for delivery)

```bash
python -m app.ingest_s3 --profile cloudsoc-reader --bucket "$(tfo trail_bucket)" \
    --account-id "$(tfo account_id)" --region $REGION --region us-east-1
python -m app.detect

python -m app.posture_collect --profile cloudsoc-reader --region $REGION \
    --output ../local-data/lab-posture.json
python -m app.posture_scan ../local-data/lab-posture.json
```

**Two folders.** CloudTrail files IAM and other global-service events under a `us-east-1` folder wherever the trail lives, so read both folders. Requests go to the bucket's own region (the first `--region`, or `--bucket-region`), which works even when `us-east-1` itself is blocked. Ingestion is idempotent, so re-run it as later batches arrive.

### 4. Verify

Open the dashboard. You should see:

| Source | Expected |
|---|---|
| `iam-persistence` | `iam-user-created` (low), `admin-policy-attached` (high), `access-key-created` (medium), grouped into **"Possible IAM persistence"** for your admin identity |
| `failed-call-burst` | `failed-call-burst` (medium) for the denied role's session: **"Possible stolen credential probing"** |
| `logging-tampering` | `cloudtrail-logging-stopped` (critical) and `cloudtrail-trail-deleted` (**high**, because the call failed), grouped into **"Audit logging tampered"** |
| Posture scan | `sg-admin-port-open-to-internet` (high) for `cloudsoc-lab-open-ssh`. `s3-public-access-not-blocked` for the unblocked bucket **only if** your account-level Block Public Access is off; if it's on, the bucket correctly passes |

Also expect activity you didn't script: Terraform's own API calls, console browsing, and AWS services acting on your behalf. That's normal background telemetry. Real data is noisier than fixtures, so look at which rules stay quiet as well as which fire. Any record the normalizer rejects is logged with its position and reason.

Optional opt-in test against the live bucket: see `tests/test_aws_live.py`.

### 5. Tear down (same day)

```bash
cd infra/terraform
terraform destroy   # review the list: 17 to destroy; the log buckets are emptied first
```

Then check nothing is left:

```bash
aws iam get-user --user-name cloudsoc-lab-scenario-user --profile cloudsoc-admin   # expect NoSuchEntity
aws cloudtrail describe-trails --profile cloudsoc-admin --region $REGION --query 'trailList[].Name'  # expect []
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=cloudsoc-lab \
    --profile cloudsoc-admin --region $REGION --query 'ResourceTagMappingList[].ResourceARN'  # expect []
```

Finally, remove the `cloudsoc-reader` and `cloudsoc-lab-admin` profiles from `~/.aws/config` and delete `local-data/lab-posture.json`.

## Verified run (2026-12-22)

The lab was run once end to end on a new AWS account (Free plan, so in us-east-2), then destroyed the same day.

| Step | Result |
|---|---|
| `terraform apply` | 17 resources created |
| Reader role | Read calls succeeded; a write attempt was denied |
| Scenarios | All three ran with exit code 0. The monitoring trail kept logging throughout |
| Ingest (us-east-2 and us-east-1 folders) | 192 real CloudTrail events, 0 rejected |
| Detect | 8 findings: `iam-user-created` ×2, `access-key-created` ×2, `admin-policy-attached`, `failed-call-burst` (6 denials in 1 second across 6 services), `cloudtrail-logging-stopped`, `cloudtrail-trail-deleted` (a failed attempt) |
| Anomaly model | 7 activity hours scored, 3 unusual: both hours of scenario activity by the admin role, and the denied role's burst |
| Correlation | One incident, "Audit logging tampered", risk 100. The denied role's burst stays a lone medium finding |
| Posture | 4 of 4 snapshot sections collected; 7 checks passed; exactly the 2 planted weaknesses found (`sg-admin-port-open-to-internet`, `s3-public-access-not-blocked`) |
| `pytest -m aws` | 1 passed |
| `terraform destroy` | 17 resources destroyed; no trails, lab roles, users, buckets, VPCs, or security groups left |

**What the live run found that the offline tests had missed:**

1. **Stopping a trail loses its own `StopLogging` event.** In the first run, the scenario stopped the monitoring trail. `StopLogging`, the `AttachUserPolicy` before it, and the denied calls never reached S3, though Event history showed them. The fix is the separate target trail, with tampering run last.
2. **Global events land in the `us-east-1` folder**, even for a trail in another region. The ingester now takes `--region` more than once and reads every folder through the bucket's own region (`--bucket-region`), because the Free plan blocks calls to us-east-1.
3. **False positive: root without MFA.** The new account's root user is centrally managed, with no password and no access keys, so there is nothing to protect with MFA. `root-mfa-disabled` now fails only when root has a password or keys (or that is unknown).
4. **False positive: failed-call burst on Terraform.** Terraform checks for optional settings by reading them, and gets `NoSuch…` "not found" errors. Seven of them in a few seconds triggered the burst rule against the admin role. The rule now counts only authorization denials.

Each fix has a regression test.

## Cost

| Item | Price (us-east-1) | Lab usage | Cost |
|---|---|---|---|
| CloudTrail management events | First copy in each region is **free**; additional trails (including the target trail) $2.00 per 100,000 events | A few thousand events | $0 for the main trail; fractions of a cent for the target trail |
| S3 storage and requests | ~$0.023/GB-month; $0.005 per 1,000 PUT/LIST; $0.0004 per 1,000 GET | A few MB, a few hundred requests | < $0.01 |
| IAM, VPC, security groups, STS | Free | | $0 |
| Total for a same-day lab | | | **well under $1** |

Nothing in the lab runs compute: no EC2 instances, NAT gateways, or load balancers, which are the usual sources of surprise bills. Set an **AWS Budget** alert (for example $5) on the account anyway.

## Security review

- **Least privilege.**
  - The reader role can list and get objects under the CloudTrail prefix of one bucket, and make the ten read-only configuration calls the posture checks need. It can't write, delete, or decrypt with KMS.
  - The scenario script runs with your admin profile because it *must* make IAM and CloudTrail changes. It's a lab-only tool, guarded by account ID and tags.
- **Trust policies.** Both lab roles trust only principals in the same account, and those principals still need `sts:AssumeRole` permission. No cross-account or public trust.
- **Log integrity.**
  - Only the trail can write to the bucket, and `aws:SourceArn` prevents confused-deputy use by other trails.
  - Log file validation produces signed digests.
  - TLS is enforced.
  - Because this is a lab, `force_destroy` lets teardown delete logs. A production log archive would do the opposite: versioning, Object Lock, a separate account, and an explicit deny on deletes.
- **Deliberate weaknesses, contained.**
  - The open security group is in a VPC with no internet gateway and no instances.
  - The unblocked bucket has no policy and no objects.
  - The denied role has no permissions.
  - The scenario user never holds AdministratorAccess and an access key at the same time, and is deleted even if a step fails.
- **No secrets in Git.** Terraform state, plans, `local-data/`, and AWS credential files are gitignored. CloudSOC never takes keys as arguments; the credential chain supplies temporary role credentials.
- **Logging pause.** `logging-tampering` stops the *target* trail for about a second. Stopping a trail loses more than that second (see step 2), which is exactly why the rule exists. The scenario refuses to stop the monitoring trail, and you should never run it on a trail you depend on.
