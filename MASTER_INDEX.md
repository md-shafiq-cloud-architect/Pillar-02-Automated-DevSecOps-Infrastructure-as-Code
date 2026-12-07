# Master Index: Pillar-02-Automated-DevSecOps-Infrastructure-as-Code

## Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline

| ID | File | Path | Status |
|---|---|---|---|
| `code_01` | `code_01_verify_cdk_bootstrap_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_01_verify_cdk_bootstrap_guard.py` | Verified — `Notes [1, 18, 19]` |
| `code_02` | `code_02_codeconnections_github_source_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_02_codeconnections_github_source_guard.py` | Verified — `Notes [11, 12, 13, 14, 19]` |
| `code_03` | `code_03_github_pr_branch_protection_rule.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_03_github_pr_branch_protection_rule.py` | Verified — `Notes [15]` |
| `code_04` | `code_04_iam_access_analyzer_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_04_iam_access_analyzer_guard.py` | Verified — `Notes [2, 5]` |
| `code_05` | `code_05_cicd_policy_validator_gate.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_05_cicd_policy_validator_gate.py` | Verified — `Notes [2, 5]` |
| `code_06` | `code_06_codebuild_unit_test_project.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_06_codebuild_unit_test_project.py` | Verified — `Notes [8, 20, 21]` |
| `code_07` | `code_07_ecr_immutable_kms_vault.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_07_ecr_immutable_kms_vault.py` | Verified — `Notes [2, 6, 10, 22]` |
| `code_08` | `code_08_ecr_lifecycle_cleanup_policy.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_08_ecr_lifecycle_cleanup_policy.py` | Verified — `Notes [22]` |
| `code_09` | `code_09_inspector_ecr_scan_gate.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_09_inspector_ecr_scan_gate.py` | Verified — `Notes [22, 23]` |
| `code_10` | `code_10_codebuild_docker_push_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_10_codebuild_docker_push_guard.py` | Verified — `Notes [9, 10, 23, 28]` |
| `code_11` | `code_11_codepipeline_artifact_kms_bucket.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_11_codepipeline_artifact_kms_bucket.py` | Verified — `Notes [19, 20]` |
| `code_12` | `code_12_codepipeline_ci_orchestrator.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_12_codepipeline_ci_orchestrator.py` | Verified — `Notes [3, 16, 17, 19, 20, 23, 28]` |
| `code_13` | `code_13_ecs_isolated_vpc_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_13_ecs_isolated_vpc_guard.py` | Verified — `Notes [27, 29]` |
| `code_14` | `code_14_ecs_fargate_cluster_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_14_ecs_fargate_cluster_guard.py` | Verified — `Notes [3, 6, 7, 26, 27]` |
| `code_15` | `code_15_ecs_task_least_privilege_roles.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_15_ecs_task_least_privilege_roles.py` | Verified — `Notes [26, 27]` |
| `code_16` | `code_16_alb_fargate_healthcheck_guard.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_16_alb_fargate_healthcheck_guard.py` | Verified — `Notes [8, 27]` |
| `code_17` | `code_17_prod_manual_approval_gate.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_17_prod_manual_approval_gate.py` | Verified — `Notes [4, 24, 25, 29, 30]` |
| `code_18` | `code_18_full_stack_safe_teardown_audit.py` | `Subject-01-Integrating-IAM-Access-Analyzer-into-a-CICD-Pipeline/code_18_full_stack_safe_teardown_audit.py` | Verified — `Notes [2, 31]` |

## Subject-02: How AWS CloudFormation Works

| Code File | Subject | Topic | Search Keywords & Synonyms |
| :--- | :--- | :--- | :--- |
| [`code_01_cfn_template_syntax_and_guard_validator.py`](./Subject-02-How-CloudFormation-Works/code_01_cfn_template_syntax_and_guard_validator.py) | Subject-02 | Template Syntax & Guard Policy Validator | CloudFormation, IaC, Governance — `Notes [1, 4, 5, 8, 9, 15, 21, 22, 23]` |
| [`code_02_cfn_dynamic_secrets_and_noecho_guard.py`](./Subject-02-How-CloudFormation-Works/code_02_cfn_dynamic_secrets_and_noecho_guard.py) | Subject-02 | Dynamic References & NoEcho Secret Guard | CloudFormation, IaC, Governance — `Notes [6, 10, 33, 34, 35, 36, 148, 218]` |
| [`code_03_cfn_safe_stack_creation_and_iam_ack.py`](./Subject-02-How-CloudFormation-Works/code_03_cfn_safe_stack_creation_and_iam_ack.py) | Subject-02 | Safe Stack Creation & IAM Capability Gate | CloudFormation, IaC, Governance — `Notes [3, 11, 38, 41, 106, 207]` |
| [`code_04_cfn_change_set_and_replacement_shield.py`](./Subject-02-How-CloudFormation-Works/code_04_cfn_change_set_and_replacement_shield.py) | Subject-02 | Change Set Preview & Database Replacement Shield | CloudFormation, IaC, Governance — `Notes [1, 108, 109, 110, 111, 113, 115, 116, 117, 119]` |
| [`code_05_cfn_drift_detection_and_remediation.py`](./Subject-02-How-CloudFormation-Works/code_05_cfn_drift_detection_and_remediation.py) | Subject-02 | Drift Detection & Remediation Guard | CloudFormation, IaC, Governance — `Notes [4, 114, 134, 135, 136, 137]` |
| [`code_06_cfn_termination_and_stack_policy_lock.py`](./Subject-02-How-CloudFormation-Works/code_06_cfn_termination_and_stack_policy_lock.py) | Subject-02 | Termination Protection & Stack Policy Lock | CloudFormation, IaC, Governance — `Notes [4, 120, 121, 122, 123, 124, 125]` |
| [`code_07_cfn_rollback_triggers_and_failure_recovery.py`](./Subject-02-How-CloudFormation-Works/code_07_cfn_rollback_triggers_and_failure_recovery.py) | Subject-02 | Rollback Triggers & Stuck Update Recovery | CloudFormation, IaC, Governance — `Notes [4, 126, 127, 128, 129, 130, 131, 132, 133]` |
| [`code_08_cfn_iac_generator_and_resource_import.py`](./Subject-02-How-CloudFormation-Works/code_08_cfn_iac_generator_and_resource_import.py) | Subject-02 | IaC Generator & Zero-Downtime Resource Import | CloudFormation, IaC, Governance — `Notes [4, 24, 138, 139, 140, 141, 142, 143, 144]` |
| [`code_09_cfn_stack_refactoring_and_nested_stacks.py`](./Subject-02-How-CloudFormation-Works/code_09_cfn_stack_refactoring_and_nested_stacks.py) | Subject-02 | Stack Refactoring & Nested Stacks Guard | CloudFormation, IaC, Governance — `Notes [4, 7, 145, 146, 147, 148, 149]` |
| [`code_10_cfn_express_mode_and_quick_create_guard.py`](./Subject-02-How-CloudFormation-Works/code_10_cfn_express_mode_and_quick_create_guard.py) | Subject-02 | Express Mode & Quick-Create URL Builder | CloudFormation, IaC, Governance — `Notes [4, 150, 151, 152, 153]` |
| [`code_11_cfn_custom_resource_and_wait_condition.py`](./Subject-02-How-CloudFormation-Works/code_11_cfn_custom_resource_and_wait_condition.py) | Subject-02 | Custom Resource & WaitCondition Signal Guard | CloudFormation, IaC, Governance — `Notes [4, 154, 155, 156, 157, 158, 159]` |
| [`code_12_cfn_macros_and_registry_modules_guard.py`](./Subject-02-How-CloudFormation-Works/code_12_cfn_macros_and_registry_modules_guard.py) | Subject-02 | Macros & Private Registry Modules Guard | CloudFormation, IaC, Governance — `Notes [4, 160, 161, 162, 163, 164, 165, 166]` |
| [`code_13_cfn_ecs_blue_green_codedeploy_guard.py`](./Subject-02-How-CloudFormation-Works/code_13_cfn_ecs_blue_green_codedeploy_guard.py) | Subject-02 | ECS Blue/Green & CodeDeploy Hook Guard | CloudFormation, IaC, Governance — `Notes [4, 167, 168, 169, 170, 171]` |
| [`code_14_cfn_ec2_autoscaling_and_alb_bootstrap.py`](./Subject-02-How-CloudFormation-Works/code_14_cfn_ec2_autoscaling_and_alb_bootstrap.py) | Subject-02 | EC2 cfn-init Bootstrap, Auto Scaling & ALB Guard | CloudFormation, IaC, Governance — `Notes [4, 29, 30, 31, 32, 37, 45, 51, 52, 53, 54, 65]` |
| [`code_15_cfn_rds_dynamodb_and_s3_retention_guard.py`](./Subject-02-How-CloudFormation-Works/code_15_cfn_rds_dynamodb_and_s3_retention_guard.py) | Subject-02 | Stateful Storage Retention Guard (RDS, DynamoDB & S3) | CloudFormation, IaC, Governance — `Notes [4, 24, 25, 26, 27, 28, 39, 40, 62, 63, 64]` |
| [`code_16_cfn_stacksets_multi_account_governance.py`](./Subject-02-How-CloudFormation-Works/code_16_cfn_stacksets_multi_account_governance.py) | Subject-02 | StackSets Multi-Account & Multi-Region Governance | CloudFormation, IaC, Governance — `Notes [4, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88]` |
| [`code_17_cfn_stacksets_target_account_gates.py`](./Subject-02-How-CloudFormation-Works/code_17_cfn_stacksets_target_account_gates.py) | Subject-02 | StackSets Target Account Gates & Stack Import Guard | CloudFormation, IaC, Governance — `Notes [4, 78, 84, 85, 86, 87, 88, 231]` |
| [`code_18_cfn_git_sync_and_codeconnections_guard.py`](./Subject-02-How-CloudFormation-Works/code_18_cfn_git_sync_and_codeconnections_guard.py) | Subject-02 | Git Sync & CodeConnections Governance (Nov 2026) | CloudFormation, IaC, Governance — `Notes [4, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189]` |
| [`code_19_cfn_codepipeline_cicd_automation.py`](./Subject-02-How-CloudFormation-Works/code_19_cfn_codepipeline_cicd_automation.py) | Subject-02 | CodePipeline CI/CD Deploy Action & Artifact Guard | CloudFormation, IaC, Governance — `Notes [4, 172, 173, 174, 175, 176, 177, 178]` |
| [`code_20_cfn_zero_trust_iam_privatelink_audit.py`](./Subject-02-How-CloudFormation-Works/code_20_cfn_zero_trust_iam_privatelink_audit.py) | Subject-02 | Zero-Trust Confused Deputy, 300k Quota & Proactive Hooks | CloudFormation, IaC, Governance — `Notes [4, 2, 190 - 232]` |
