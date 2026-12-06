# Subject-01: Integrating IAM Access Analyzer into a CI/CD Pipeline

**Architect:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Pillar:** Pillar-02 — Automated DevSecOps & Infrastructure as Code (IaC)  
**Architecture Coverage:** 18 Single-Responsibility Python Security Guards (`code_01` – `code_18`)

---

## Architectural X-Ray: `code_01` to `code_18`

### Phase 1: Foundation, Source Governance & Shift-Left IAM Validation (`code_01` – `code_05`)
1. **`code_01_verify_cdk_bootstrap_guard.py (Linked Notes: `[1, 18, 19]`)`**: Verifies caller account identity (`sts:GetCallerIdentity`) and validates that the AWS CDK foundation stack (`CDKToolkit`) exists in a healthy state at bootstrap version `>= 14` with strict read-only permissions.
2. **`code_02_codeconnections_github_source_guard.py (Linked Notes: `[11, 12, 13, 14, 19]`)`**: Provisions an idempotent, private AWS CodeCommit source repository (`cicd-workshop`) scoped strictly to the exact repository ARN.
3. **`code_03_github_pr_branch_protection_rule.py (Linked Notes: `[15]`)`**: Enforces peer-review governance via a CodeCommit Approval Rule Template requiring at least 1 explicit approval before merging into `refs/heads/main`.
4. **`code_04_iam_access_analyzer_guard.py (Linked Notes: `[2, 5]`)`**: Activates and verifies an account-level AWS IAM Access Analyzer (`cicd-account-access-analyzer`) to continuously detect unintended external exposure.
5. **`code_05_cicd_policy_validator_gate.py (Linked Notes: `[2, 5]`)`**: Acts as a shift-left CI/CD policy gatekeeper using `accessanalyzer:ValidatePolicy`, blocking builds on `ERROR` or `SECURITY_WARNING` findings.

### Phase 2: Quality Gates, Hardened Container Supply Chain & CVE Blocking (`code_06` – `code_10`)
6. **`code_06_codebuild_unit_test_project.py (Linked Notes: `[8, 20, 21]`)`**: Creates an isolated AWS CodeBuild unit-testing project (`cicd-workshop-unit-test-runner`) with a dedicated test report group (`NO_EXPORT`).
7. **`code_07_ecr_immutable_kms_vault.py (Linked Notes: `[2, 6, 10, 22]`)`**: Provisions a hardened Amazon ECR container registry (`ecr-stack-myapp`) with `IMMUTABLE` image tags, `scanOnPush=True`, and encryption at rest.
8. **`code_08_ecr_lifecycle_cleanup_policy.py (Linked Notes: `[22]`)`**: Attaches an ECR Lifecycle Policy expiring untagged layers after 7 days and retaining only the latest 10 tagged production releases.
9. **`code_09_inspector_ecr_scan_gate.py (Linked Notes: `[22, 23]`)`**: Enables Amazon Inspector continuous ECR scanning and blocks promotion if any `CRITICAL` or `HIGH` CVEs exist.
10. **`code_10_codebuild_docker_push_guard.py (Linked Notes: `[9, 10, 23, 28]`)`**: Configures the Docker build project (`cicd-workshop-docker-ecr-builder`) with push permissions scoped exclusively to the target ECR repository ARN.

### Phase 3: Pipeline Orchestration, Isolated ECS Fargate & Gated Delivery (`code_11` – `code_18`)
11. **`code_11_codepipeline_artifact_kms_bucket.py (Linked Notes: `[19, 20]`)`**: Provisions a versioned, encrypted S3 artifact bucket with full 4-layer Public Access Block enforced.
12. **`code_12_codepipeline_ci_orchestrator.py (Linked Notes: `[3, 16, 17, 19, 20, 23, 28]`)`**: Orchestrates `CICD_Pipeline` connecting CodeCommit `main` source triggers to automated quality testing.
13. **`code_13_ecs_isolated_vpc_guard.py (Linked Notes: `[27, 29]`)`**: Creates a dedicated Amazon VPC (`10.20.0.0/16`) with DNS resolution and hostnames enabled for segregated environments.
14. **`code_14_ecs_fargate_cluster_guard.py (Linked Notes: `[3, 6, 7, 26, 27]`)`**: Provisions a serverless Amazon ECS Fargate cluster (`cicd-workshop-fargate-cluster`) with Container Insights enabled.
15. **`code_15_ecs_task_least_privilege_roles.py (Linked Notes: `[26, 27]`)`**: Configures the ECS Task Execution Role with zero-wildcard resource scoping restricted to `ecr-stack-myapp` and `/ecs/hello-app:*`.
16. **`code_16_alb_fargate_healthcheck_guard.py (Linked Notes: `[8, 27]`)`**: Provisions an ALB IP Target Group on port `8081` with accelerated `/healthcheck` probes (`6s` interval).
17. **`code_17_prod_manual_approval_gate.py (Linked Notes: `[4, 24, 25, 29, 30]`)`**: Enforces human-in-the-loop gated delivery by inspecting and approving `Deploy-Production/Approve-Deploy-Prod`.
18. **`code_18_full_stack_safe_teardown_audit.py (Linked Notes: `[2, 31]`)`**: Purges ECR images first, deletes stacks in reverse dependency order, and audits zero orphaned NAT Gateways or ALBs.

## Production Control & Emergency Kill-Switch (`code_01` - `code_18`)

| Code | Production Guard | Emergency Kill-Switch |
|---|---|---|
| `code_01` | Verify account lock & CDKToolkit >= v14 before deploy | Read-only; abort & rotate STS keys on mismatch |
| `code_02` | Initialize `cicd-workshop` CodeCommit repo | Run `cleanup_resources()` or revoke `codecommit:GitPush` |
| `code_03` | Enforce 1-approver PR rule on `main` | Disassociate rule temporarily for hotfix, then re-apply |
| `code_04` | Activate account-level IAM Access Analyzer | Run `cleanup_resources()` to disable analyzer |
| `code_05` | Run `validate_policy` gate before merge | Fix wildcard ARN rather than bypassing gate |
| `code_06` | Provision CodeBuild pytest runner & report group | Call `cleanup_resources()` or `stop_build` |
| `code_07` | Create IMMUTABLE & scanOnPush ECR vault | Run `cleanup_resources(force=True)` or revoke `ecr:PutImage` |
| `code_08` | Apply ECR lifecycle cleanup (untagged >7d, keep 10) | Delete lifecycle policy if rollback image retention needed |
| `code_09` | Block CRITICAL/HIGH CVEs via Inspector scan gate | Patch base Dockerfile, rebuild new tag, re-scan |
| `code_10` | Configure scoped Docker push CodeBuild project | Delete project or revoke `ecr:GetAuthorizationToken` |
| `code_11` | Harden S3 artifact bucket (PublicAccessBlock + SSE) | Purge object versions and delete bucket |
| `code_12` | Orchestrate `CICD_Pipeline` Source -> Test stages | Delete pipeline or disable inbound stage transition |
| `code_13` | Create isolated `10.20.0.0/16` VPC | Apply `DenyAll` NACL and delete VPC |
| `code_14` | Provision ECS Fargate cluster with Container Insights | Scale tasks to `0` and delete cluster |
| `code_15` | Enforce zero-wildcard ECS Task Execution Role | Delete role/policy to revoke ECR pull & logs |
| `code_16` | Configure ALB Target Group (`8081`, `6s` `/healthcheck`) | Detach ALB listener rule and delete target group |
| `code_17` | Enforce manual approval gate on `Deploy-Production` | Submit `Rejected` via `put_approval_result` |
| `code_18` | Purge ECR, delete stacks in reverse order, audit NAT/ALB | Re-run `run_guard()` to ensure `$0` residual billing |
