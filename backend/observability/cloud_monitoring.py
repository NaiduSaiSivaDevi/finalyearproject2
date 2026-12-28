"""Real cloud infrastructure monitoring integrations (AWS CloudWatch, Azure Monitor, GCP Monitoring).

Never generates fake metrics or claims connectivity without valid credentials and a successful live API call.
"""

from datetime import datetime, timedelta
import os
from typing import Any, Dict, List


def _aws_cloudwatch_status() -> Dict[str, Any]:
    has_key = bool(os.getenv("AWS_ACCESS_KEY_ID"))
    has_secret = bool(os.getenv("AWS_SECRET_ACCESS_KEY"))
    region = (os.getenv("AWS_DEFAULT_REGION") or os.getenv("AWS_REGION") or "us-east-1").strip()
    configured = has_key and has_secret

    base: Dict[str, Any] = {
        "provider": "aws",
        "name": "AWS CloudWatch",
        "region": region,
        "configured": configured,
        "connected": False,
        "status": "not_configured",
        "sdk_installed": False,
        "required_env": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"],
        "metrics": [],
        "services": [],
        "detail": "",
    }

    try:
        import boto3  # type: ignore

        base["sdk_installed"] = True
    except ImportError:
        base["status"] = "sdk_missing" if configured else "not_configured"
        base["detail"] = (
            "AWS credentials detected, but 'boto3' is not installed. Run: pip install -r requirements-cloud.txt"
            if configured
            else "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are not configured. Install boto3 and set credentials to enable CloudWatch."
        )
        return base

    if not configured:
        base["detail"] = "AWS credentials not configured in environment variables."
        return base

    try:
        cw = boto3.client("cloudwatch", region_name=region)
        listed = cw.list_metrics(Namespace="AWS/EC2", MetricName="CPUUtilization")
        metrics_found = listed.get("Metrics", [])[:10]
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(hours=1)
        metric_items: List[Dict[str, Any]] = []

        for m in metrics_found[:5]:
            dims = m.get("Dimensions", [])
            stat = cw.get_metric_statistics(
                Namespace="AWS/EC2",
                MetricName="CPUUtilization",
                Dimensions=dims,
                StartTime=start_time,
                EndTime=end_time,
                Period=300,
                Statistics=["Average", "Maximum"],
            )
            dps = sorted(stat.get("Datapoints", []), key=lambda x: x["Timestamp"])
            latest = dps[-1] if dps else None
            dim_label = ", ".join(f"{d['Name']}={d['Value']}" for d in dims) or "account"
            metric_items.append(
                {
                    "namespace": "AWS/EC2",
                    "metric": "CPUUtilization",
                    "resource": dim_label,
                    "value": round(latest["Average"], 2) if latest else None,
                    "max": round(latest["Maximum"], 2) if latest else None,
                    "unit": "Percent",
                    "timestamp": latest["Timestamp"].isoformat() if latest else None,
                }
            )

        base["connected"] = True
        base["status"] = "connected"
        base["metrics"] = metric_items
        base["services"] = [
            {"service": "EC2 CloudWatch", "status": "healthy", "resources": len(metrics_found)}
        ]
        base["detail"] = f"Connected to AWS CloudWatch ({region}); {len(metrics_found)} EC2 CPU metric streams discovered."
    except Exception as exc:
        base["status"] = "error"
        base["detail"] = f"AWS CloudWatch connection failed: {exc}"

    return base


def _azure_monitor_status() -> Dict[str, Any]:
    tenant = bool(os.getenv("AZURE_TENANT_ID"))
    client = bool(os.getenv("AZURE_CLIENT_ID"))
    secret = bool(os.getenv("AZURE_CLIENT_SECRET"))
    sub_id = (os.getenv("AZURE_SUBSCRIPTION_ID") or "").strip()
    configured = tenant and client and secret and bool(sub_id)

    base: Dict[str, Any] = {
        "provider": "azure",
        "name": "Azure Monitor",
        "region": None,
        "configured": configured,
        "connected": False,
        "status": "not_configured",
        "sdk_installed": False,
        "required_env": [
            "AZURE_TENANT_ID",
            "AZURE_CLIENT_ID",
            "AZURE_CLIENT_SECRET",
            "AZURE_SUBSCRIPTION_ID",
        ],
        "metrics": [],
        "services": [],
        "detail": "",
    }

    try:
        from azure.identity import DefaultAzureCredential  # type: ignore
        from azure.mgmt.monitor import MonitorManagementClient  # type: ignore

        base["sdk_installed"] = True
    except ImportError:
        base["status"] = "sdk_missing" if configured else "not_configured"
        base["detail"] = (
            "Azure credentials detected, but azure-identity/azure-mgmt-monitor are not installed."
            if configured
            else "Azure Monitor credentials are not configured in environment variables."
        )
        return base

    if not configured:
        base["detail"] = "Azure service principal and subscription ID are not configured."
        return base

    try:
        credential = DefaultAzureCredential()
        client_obj = MonitorManagementClient(credential, sub_id)
        defs = list(client_obj.metric_definitions.list(f"/subscriptions/{sub_id}"))[:5]
        base["connected"] = True
        base["status"] = "connected"
        base["services"] = [
            {"service": "Azure Monitor", "status": "healthy", "resources": len(defs)}
        ]
        base["metrics"] = [
            {
                "namespace": d.namespace,
                "metric": d.name.localized_value if d.name else "unknown",
                "resource": sub_id,
                "value": None,
                "unit": str(d.unit) if d.unit else "-",
                "timestamp": datetime.utcnow().isoformat(),
            }
            for d in defs
        ]
        base["detail"] = f"Connected to Azure Monitor subscription ({len(defs)} metric definitions queried)."
    except Exception as exc:
        base["status"] = "error"
        base["detail"] = f"Azure Monitor connection failed: {exc}"

    return base


def _gcp_monitoring_status() -> Dict[str, Any]:
    creds_path = (os.getenv("GOOGLE_APPLICATION_CREDENTIALS") or "").strip()
    project_id = (os.getenv("GCP_PROJECT_ID") or "").strip()
    creds_exists = bool(creds_path) and os.path.isfile(creds_path)
    configured = creds_exists and bool(project_id)

    base: Dict[str, Any] = {
        "provider": "gcp",
        "name": "Google Cloud Monitoring",
        "region": None,
        "configured": configured,
        "connected": False,
        "status": "not_configured",
        "sdk_installed": False,
        "required_env": ["GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT_ID"],
        "metrics": [],
        "services": [],
        "detail": "",
    }

    try:
        from google.cloud import monitoring_v3  # type: ignore

        base["sdk_installed"] = True
    except ImportError:
        base["status"] = "sdk_missing" if configured else "not_configured"
        base["detail"] = (
            "GCP credentials detected, but 'google-cloud-monitoring' is not installed."
            if configured
            else "GCP_PROJECT_ID and GOOGLE_APPLICATION_CREDENTIALS are not configured."
        )
        return base

    if not configured:
        if creds_path and not creds_exists:
            base["detail"] = "GOOGLE_APPLICATION_CREDENTIALS points to a file that does not exist."
        else:
            base["detail"] = "GCP Monitoring credentials are not configured in environment variables."
        return base

    try:
        client_obj = monitoring_v3.MetricServiceClient()
        project_name = f"projects/{project_id}"
        descriptors = []
        for idx, desc in enumerate(client_obj.list_metric_descriptors(name=project_name)):
            descriptors.append(desc)
            if idx >= 4:
                break
        base["connected"] = True
        base["status"] = "connected"
        base["services"] = [
            {"service": "Cloud Monitoring", "status": "healthy", "resources": len(descriptors)}
        ]
        base["metrics"] = [
            {
                "namespace": d.type.split("/")[0] if "/" in d.type else "gcp",
                "metric": d.type,
                "resource": project_id,
                "value": None,
                "unit": d.unit or "-",
                "timestamp": datetime.utcnow().isoformat(),
            }
            for d in descriptors
        ]
        base["detail"] = f"Connected to Google Cloud Monitoring ({project_id})."
    except Exception as exc:
        base["status"] = "error"
        base["detail"] = f"Google Cloud Monitoring connection failed: {exc}"

    return base


def get_cloud_monitoring_overview() -> Dict[str, Any]:
    providers = [
        _aws_cloudwatch_status(),
        _azure_monitor_status(),
        _gcp_monitoring_status(),
    ]
    connected_count = sum(1 for p in providers if p["connected"])
    return {
        "connected_count": connected_count,
        "total_providers": len(providers),
        "providers": providers,
    }


def get_cloud_provider_monitoring(provider: str) -> Dict[str, Any]:
    key = provider.strip().lower()
    if key == "aws":
        return _aws_cloudwatch_status()
    if key == "azure":
        return _azure_monitor_status()
    if key == "gcp":
        return _gcp_monitoring_status()
    raise ValueError("Provider must be one of: aws, azure, gcp")
