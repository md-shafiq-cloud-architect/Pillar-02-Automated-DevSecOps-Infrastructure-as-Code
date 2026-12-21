![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: Integrating IAM Access Analyzer into a CI/CD Pipeline

## Part I: Architect X-Ray & Threat Controls (18 Guards)

### 1. `code_01_verify_cdk_bootstrap_guard.py` — Linked Notes: `[1, 18, 19]`
Verifies caller account identity and validates that the AWS CDK foundation stack (`CDKToolkit`) exists in a healthy state at bootstrap version `>= 14` before any pipeline deployment begins.
- **Async Q&A 1:** *Why check `BootstrapVersion >= 14`?* Modern CDK asset publishing and IAM lookup roles require v14+ stack templates.
- **Async Q&A 2:** *What happens if `CDKToolkit` is missing?* Raises a clear pre-flight error instructing operators to run `cdk bootstrap`.

### 2. `code_02_codeconnections_github_source_guard.py` — Linked Notes: `[11, 12, 13, 14, 19]`
Provisions an AWS CodeConnections GitHub connection (`cicd-workshop-github-conn`) to replace legacy CodeCommit repositories in new AWS accounts.
- **Async Q&A 1:** *Why migrate from CodeCommit to AWS CodeConnections?* AWS discontinued new CodeCommit repository creation for new AWS accounts, making GitHub/CodeConnections the 2026 standard.
- **Async Q&A 2:** *How are duplicate connections avoided?* Paginates `list_connections` by `ConnectionName` before creating a new resource.

### 3. `code_03_github_pr_branch_protection_rule.py` — Linked Notes: `[15]`
Audits the CodePipeline source stage configuration to verify that production deployments trigger exclusively from the protected `main` branch (`BranchName == "main"`).
- **Async Q&A 1:** *Why enforce `main` branch locking?* Prevents unreviewed feature or `pull_request_test` branches from triggering builds.
- **Async Q&A 2:** *Does this check require cleanup?* No, it is a stateless read-only pipeline configuration audit.

### 4. `code_04_iam_access_analyzer_guard.py` — Linked Notes: `[2, 5]`
Activates and verifies an account-level External IAM Access Analyzer (`cicd-account-access-analyzer`) to continuously detect unintended cross-account or public access.
- **Async Q&A 1:** *Why paginate `list_analyzers` first?* AWS permits only one `ACCOUNT` external analyzer per region, avoiding `ConflictException`.
- **Async Q&A 2:** *Does an external analyzer incur monthly per-entity charges?* No, external access analysis is free of analyzer fees.

### 5. `code_05_cicd_policy_validator_gate.py` — Linked Notes: `[2, 5]`
Acts as a shift-left CI/CD policy gatekeeper using `ValidatePolicy`, blocking pipeline progression whenever `ERROR` or `SECURITY_WARNING` findings appear.
- **Async Q&A 1:** *Why ignore `SUGGESTION` findings in the build gate?* Prevents non-critical style hints from breaking valid deployments.
- **Async Q&A 2:** *Is `ValidatePolicy` billed per call?* No, basic IAM policy grammar and security validation is completely free.

### 6. `code_06_codebuild_unit_test_project.py` — Linked Notes: `[8, 20, 21]`
Creates an isolated AWS CodeBuild unit-testing project (`cicd-workshop-unit-test-runner`) with a dedicated `JUNITXML` test report group (`NO_EXPORT`).
- **Async Q&A 1:** *Why use Lambda compute for unit tests?* Provides sub-second cold starts with zero queue wait times for lightweight `pytest` suites.
- **Async Q&A 2:** *How long does CodeBuild retain test reports?* 30 days by default unless exported to S3.

### 7. `code_07_ecr_immutable_kms_vault.py` — Linked Notes: `[2, 6, 10, 22]`
Provisions a hardened Amazon ECR container registry (`ecr-stack-myapp`) with `IMMUTABLE` image tags, `scanOnPush=True`, and KMS encryption at rest.
- **Async Q&A 1:** *Why enforce `IMMUTABLE` tags?* Stops compromised or accidental pushes from overwriting an already-tested release tag.
- **Async Q&A 2:** *Why enable `scanOnPush`?* Automatically triggers vulnerability scanning the moment a new image lands in ECR.

### 8. `code_08_ecr_lifecycle_cleanup_policy.py` — Linked Notes: `[22]`
Attaches an ECR Lifecycle Policy expiring untagged images older than 7 days and retaining only the latest 10 tagged production releases.
- **Async Q&A 1:** *Why expire untagged images after 7 days?* Prevents orphaned intermediate build layers from inflating monthly ECR storage costs.
- **Async Q&A 2:** *Why retain the last 10 tagged images?* Guarantees rapid rollback capability to recent verified releases.

### 9. `code_09_inspector_ecr_scan_gate.py` — Linked Notes: `[22, 23]`
Enables Amazon Inspector continuous ECR scanning and blocks image promotion if any `CRITICAL` or `HIGH` CVEs exist.
- **Async Q&A 1:** *Why prefer Amazon Inspector Enhanced Scanning over ECR Basic Scanning?* Basic scanning only checks OS packages, whereas Inspector also scans Python and Node application dependencies.
- **Async Q&A 2:** *How does the gate halt a vulnerable build?* Fails the pipeline step immediately when `CRITICAL` or `HIGH` findings are detected.

### 10. `code_10_codebuild_docker_push_guard.py` — Linked Notes: `[9, 10, 23, 28]`
Configures the Docker build project (`cicd-workshop-docker-ecr-builder`) on EC2 Linux compute with push permissions scoped exclusively to the target ECR repository ARN and outputs `imagedefinitions.json`.
- **Async Q&A 1:** *Why use EC2 `STANDARD_7_0` instead of Lambda compute for Docker builds?* Building Docker images requires privileged daemon access not supported on Lambda compute.
- **Async Q&A 2:** *Why generate `imagedefinitions.json`?* Maps the container name (`hello-app`) to the exact ECR image URI for downstream ECS deployment.

### 11. `code_11_codepipeline_artifact_kms_bucket.py` — Linked Notes: `[19, 20]`
Provisions a versioned, KMS-encrypted S3 artifact bucket with all 4 Public Access Block settings enabled to store zipped pipeline artifacts.
- **Async Q&A 1:** *Why encrypt the artifact bucket with KMS?* Protects zipped source code and `imagedefinitions.json` artifacts in transit and at rest.
- **Async Q&A 2:** *Why enable bucket versioning?* Preserves artifact integrity across concurrent or queued pipeline executions.

### 12. `code_12_codepipeline_ci_orchestrator.py` — Linked Notes: `[3, 16, 17, 19, 20, 23, 28]`
Orchestrates the multi-stage `CICD_Pipeline` (`Source` -> `Code-Quality-Testing` -> `Docker-Push-ECR` -> `Deploy-Test` -> `Deploy-Production`) in `QUEUED` execution mode.
- **Async Q&A 1:** *Why set `executionMode="QUEUED"`?* Ensures rapid consecutive commits execute sequentially without cancelling in-flight deployments.
- **Async Q&A 2:** *How do stages pass outputs?* Through encrypted S3 artifact bundles (`source_output`, `docker_build_output`).

### 13. `code_13_ecs_isolated_vpc_guard.py` — Linked Notes: `[27, 29]`
Validates or provisions a multi-AZ VPC isolating public Application Load Balancers from private ECS Fargate task subnets.
- **Async Q&A 1:** *Why place ECS Fargate tasks in private subnets?* Eliminates direct public IP exposure on application containers.
- **Async Q&A 2:** *How do private tasks pull ECR images?* Through NAT Gateways or VPC PrivateLink endpoints (`ecr.api`, `ecr.dkr`, `s3`).

### 14. `code_14_ecs_fargate_cluster_guard.py` — Linked Notes: `[3, 6, 7, 26, 27]`
Provisions an Amazon ECS cluster (`EcsCluster`) with Container Insights enabled and serverless AWS Fargate capacity providers.
- **Async Q&A 1:** *Why choose AWS Fargate over EC2 launch type?* Removes OS patching, AMI management, and cluster capacity scaling overhead.
- **Async Q&A 2:** *Why enable Container Insights?* Streams CPU, memory, and network telemetry directly to CloudWatch.

### 15. `code_15_ecs_task_least_privilege_roles.py` — Linked Notes: `[26, 27]`
Creates an ECS Task Execution Role with permissions scoped strictly to pulling from the target ECR repository and writing to the designated CloudWatch log group.
- **Async Q&A 1:** *What is the difference between Task Execution Role and Task Role?* Execution Role authorizes the ECS agent to pull images and push logs; Task Role authorizes the application code itself.
- **Async Q&A 2:** *Why avoid `AmazonECSTaskExecutionRolePolicy` wildcards?* Scoping ECR and CloudWatch ARNs enforces strict least privilege.

### 16. `code_16_alb_fargate_healthcheck_guard.py` — Linked Notes: `[8, 27]`
Configures an Application Load Balancer IP target group targeting port `8081` with tuned `/healthcheck` thresholds (`healthy=2`, `unhealthy=2`, `interval=6s`).
- **Async Q&A 1:** *Why use `target_type="ip"`?* AWS Fargate tasks use `awsvpc` networking where each task receives its own ENI IP address.
- **Async Q&A 2:** *Why tune `interval=6s` and `healthy_threshold_count=2`?* Accelerates zero-downtime deployment rollouts from minutes to seconds.

### 17. `code_17_prod_manual_approval_gate.py` — Linked Notes: `[4, 24, 25, 29, 30]`
Enforces a two-step `Deploy-Production` stage pairing `ManualApprovalAction` (`run_order=1`) with `EcsDeployAction` (`run_order=2`).
- **Async Q&A 1:** *What distinguishes Continuous Delivery from Continuous Deployment?* Continuous Delivery requires a human `ManualApprovalAction` gate before production release.
- **Async Q&A 2:** *Why deploy `PipelineStack` before pushing code changes?* Prevents a mid-flight pipeline execution from being cancelled during stack updates.

### 18. `code_18_full_stack_safe_teardown_audit.py` — Linked Notes: `[2, 31]`
Purges ECR images (`batch_delete_image`), destroys CDK stacks in reverse dependency order, and audits EC2 NAT Gateways and ELBv2 Load Balancers to confirm zero lingering hourly charges.
- **Async Q&A 1:** *Why empty ECR images before `cdk destroy`?* CloudFormation fails to delete non-empty ECR repositories by default.
- **Async Q&A 2:** *Which resources cause the highest surprise bills if orphaned?* Active NAT Gateways and Application Load Balancers.

---

## Part II: Production Control, Mutation & Kill-Switch Manual (18 Guards)

* **1. `code_01_verify_cdk_bootstrap_guard.py`:** Set `EXPECTED_ACCOUNT_ID` and `AWS_REGION`, then run `verify_bootstrap_health()` to confirm `CDKToolkit` v14+. Read-only check requires zero cleanup.
* **2. `code_02_codeconnections_github_source_guard.py`:** Set `CODECONNECTION_NAME` and run `ensure_github_connection()`, then complete GitHub OAuth in Console. Run `cleanup_resources(cc, conn_arn)` to delete the connection.
* **3. `code_03_github_pr_branch_protection_rule.py`:** Set `CICD_PIPELINE_NAME` and run `audit_source_branch_lock()` to verify `main` branch enforcement. Stateless audit requires zero cleanup.
* **4. `code_04_iam_access_analyzer_guard.py`:** Set `ANALYZER_NAME` and run `ensure_external_analyzer()` to enable continuous external access monitoring. Run `cleanup_resources()` to delete the analyzer.
* **5. `code_05_cicd_policy_validator_gate.py`:** Pass candidate IAM policy JSON documents into `validate_policy_gate()`. Stateless `ValidatePolicy` check leaves zero cloud resources behind.
* **6. `code_06_codebuild_unit_test_project.py`:** Set `UNIT_TEST_PROJECT` and `CODEBUILD_ROLE_ARN` before creating the `pytest` runner. Run `cleanup_resources()` to delete the CodeBuild project and report group.
* **7. `code_07_ecr_immutable_kms_vault.py`:** Set `ECR_REPO_NAME` and `KMS_KEY_ARN` to provision an immutable registry. Empty all images before running `cleanup_resources()` to delete the repository.
* **8. `code_08_ecr_lifecycle_cleanup_policy.py`:** Set `ECR_REPO_NAME` and apply the 7-day untagged / 10-image retention lifecycle policy. Run `cleanup_resources()` to remove the lifecycle policy.
* **9. `code_09_inspector_ecr_scan_gate.py`:** Set `ECR_REPO_NAME` and `IMAGE_DIGEST` to evaluate Inspector CVE findings. Read-only scan gate requires zero resource teardown.
* **10. `code_10_codebuild_docker_push_guard.py`:** Set `DOCKER_PROJECT_NAME` and `ECR_REPO_ARN` to configure privileged Docker builds. Run `cleanup_resources()` to delete the CodeBuild project.
* **11. `code_11_codepipeline_artifact_kms_bucket.py`:** Set `ARTIFACT_BUCKET_NAME` and `KMS_KEY_ARN` to harden the S3 artifact store. Empty all object versions before calling `cleanup_resources()`.
* **12. `code_12_codepipeline_ci_orchestrator.py`:** Set `CICD_PIPELINE_NAME` and stage ARNs to deploy the `QUEUED` pipeline. Run `cleanup_resources()` to delete the pipeline.
* **13. `code_13_ecs_isolated_vpc_guard.py`:** Set `VPC_ID` or CIDR blocks to provision/verify multi-AZ private subnets. Run `cleanup_resources()` to delete NAT Gateways and VPC components.
* **14. `code_14_ecs_fargate_cluster_guard.py`:** Set `ECS_CLUSTER_NAME` to deploy the Fargate cluster with Container Insights. Stop all running tasks before calling `cleanup_resources()`.
* **15. `code_15_ecs_task_least_privilege_roles.py`:** Set `EXECUTION_ROLE_NAME` and `ECR_REPO_ARN` to create the scoped task execution role. Detach policies before calling `cleanup_resources()`.
* **16. `code_16_alb_fargate_healthcheck_guard.py`:** Set `TARGET_GROUP_ARN` to enforce port `8081` `/healthcheck` thresholds. Run `cleanup_resources()` to delete the target group and ALB.
* **17. `code_17_prod_manual_approval_gate.py`:** Set `CICD_PIPELINE_NAME` to verify `ManualApprovalAction` (`run_order=1`) precedes `EcsDeployAction` (`run_order=2`). Approve or reject releases in CodePipeline Console.
* **18. `code_18_full_stack_safe_teardown_audit.py`:** Set `CONFIRM_TEARDOWN=True` to purge ECR images, destroy stacks in reverse order, and verify zero active NAT Gateways or Load Balancers remain.
