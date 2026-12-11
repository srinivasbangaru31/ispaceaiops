from typing import Literal

AgentName = Literal[
    "azure",
    "aws",
    "soc",
    "iam",
    "devops",
    "database",
    "infrastructure",
    "general"
]


def route_question(question: str) -> AgentName:
    q = question.lower()

    # Azure identity questions are specific enough to route before generic
    # Azure/SOC terms, while preserving AWS IAM when the cloud is explicit.
    if "aws" not in q and any(term in q for term in (
        "entra", "azure iam", "azure rbac", "role assignment", "owner access",
        "who has access", "user access", "group membership", "conditional access",
        "sign-in log", "signin log", "directory audit", "service principal",
        "managed identity", "mfa", "privileged access", "pim", "app registration",
        "guest user", "iam report", "identity access", "contributor permission",
        "owner permission", "rbac", "access review", "last sign-in", "last signin",
    )):
        return "iam"

    # "Azure DevOps" also contains "Azure"; resolve the more specific
    # product name before the general cloud rule.
    if any(term in q for term in ("azure devops", "pipeline", "ci/cd", "github actions", "github workflow", "deployment", "docker", "kubernetes", "kubectl", "container")):
        return "devops"

    if any(term in q for term in (
        "defender for cloud", "security center", "security recommendation", "secure score",
        "security posture", "defender coverage", "attack path", "security finding",
        "security assessment", "regulatory compliance", "sensitive data", "data security",
        "cloud security explorer", "defender plan", "security alert", "security incident",
        "vulnerability", "malware", "threat", "soc", "sentinel",
    )):
        return "soc"

    rules = {
        "azure": [
            "azure", "virtual machine", "nsg", "network security group",
            "vm ", "vms", "server list", "servers",
            "app service", "application gateway", "azure firewall", "activity log",
            "subscription", "resource group", "azure sql", "storage account", "list of", "how many",
            "azure monitor", "azure cost", "cost management", "metrics"
        ],
        "aws": [
            "aws", "ec2", "s3 bucket",
            "cloudwatch", "vpc"
        ],
        "soc": [
            "soc", "siem", "sentinel", "defender for cloud", "security center",
            "security incident", "malware",
            "vulnerability", "threat", "incident investigation", "security alert", "rbac", "managed identity", "secret rotation",
            "security recommendation", "secure score", "security posture", "defender coverage",
            "attack path", "security finding", "security assessment", "regulatory compliance",
            "sensitive data", "data security", "cloud security explorer", "defender plan"
        ],
        "devops": [
            "pipeline", "ci/cd", "github actions", "github workflow",
            "azure devops", "deployment", "docker", "kubernetes", "kubectl", "container"
        ],
        "database": [
            "sql server", "database", "azure sql",
            "mongodb", "cosmos db", "query", "backup", "restore", "deadlock", "slow query"
        ],
        "infrastructure": [
            "windows server", "active directory", "domain controller", "ubuntu",
            "linux server", "dns", "dhcp", "proxy", "vpn", "firewall", "sftp",
            "network connectivity", "cpu", "ram", "memory usage", "disk space", "service status"
        ]
    }

    for agent, keywords in rules.items():
        if any(keyword in q for keyword in keywords):
            return agent

    return "general"
