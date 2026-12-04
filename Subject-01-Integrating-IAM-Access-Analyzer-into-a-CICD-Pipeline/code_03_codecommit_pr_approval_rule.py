import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
REPO_NAME = "cicd-workshop"
RULE_NAME = "RequireLeadArchitectApprovalMain"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageApprovalRuleTemplates",
            "Effect": "Allow",
            "Action": [
                "codecommit:CreateApprovalRuleTemplate",
                "codecommit:GetApprovalRuleTemplate",
                "codecommit:AssociateApprovalRuleTemplateWithRepository",
                "codecommit:DisassociateApprovalRuleTemplateFromRepository",
                "codecommit:DeleteApprovalRuleTemplate"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account mismatch: {account_id}")
    return account_id

def enforce_pr_approval_rule(cc_client, repo_name, rule_name):
    rule_content = json.dumps({
        "Version": "2018-11-08",
        "DestinationReferences": ["refs/heads/main"],
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}]
    })
    try:
        cc_client.get_approval_rule_template(approvalRuleTemplateName=rule_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ApprovalRuleTemplateDoesNotExistException":
            raise
        cc_client.create_approval_rule_template(
            approvalRuleTemplateName=rule_name,
            approvalRuleTemplateContent=rule_content,
            approvalRuleTemplateDescription="Enforce 1 approval before merging to main"
        )
    cc_client.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=rule_name,
        repositoryName=repo_name
    )
    return {"status": "enforced", "rule": rule_name, "repository": repo_name}

def cleanup_resources(cc_client, repo_name, rule_name):
    try:
        cc_client.disassociate_approval_rule_template_from_repository(
            approvalRuleTemplateName=rule_name, repositoryName=repo_name
        )
        cc_client.delete_approval_rule_template(approvalRuleTemplateName=rule_name)
        return {"status": "cleaned", "rule": rule_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ApprovalRuleTemplateDoesNotExistException":
            return {"status": "already_absent"}
        raise

def run_guard():
    sts = boto3.client("sts", region_name=REGION)
    cc = boto3.client("codecommit", region_name=REGION)
    verify_account_lock(sts)
    return enforce_pr_approval_rule(cc, REPO_NAME, RULE_NAME)

if __name__ == "__main__":
    print(json.dumps(run_guard(), indent=2))
