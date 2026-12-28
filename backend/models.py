from datetime import datetime
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    full_name = Column(String(255), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), default="analyst", nullable=False)  # admin, analyst, viewer
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    scans = relationship("Scan", back_populates="owner")


class CloudProvider(Base):
    __tablename__ = "cloud_providers"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    provider_type = Column(String(50), nullable=False)  # AWS, Azure, GCP
    account_id = Column(String(120), nullable=False)
    environment = Column(String(50), default="production", nullable=False)
    status = Column(String(50), default="connected", nullable=False)  # connected, disconnected
    is_demo = Column(Boolean, default=True, nullable=False)
    resource_count = Column(Integer, default=0, nullable=False)
    last_scan_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scans = relationship("Scan", back_populates="provider", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    provider_id = Column(Integer, ForeignKey("cloud_providers.id"), nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    environment = Column(String(50), default="production", nullable=False)
    status = Column(String(50), default="completed", nullable=False)
    is_demo = Column(Boolean, default=True, nullable=False)
    total_resources = Column(Integer, default=0, nullable=False)
    total_findings = Column(Integer, default=0, nullable=False)
    critical_count = Column(Integer, default=0, nullable=False)
    high_count = Column(Integer, default=0, nullable=False)
    medium_count = Column(Integer, default=0, nullable=False)
    low_count = Column(Integer, default=0, nullable=False)
    duration_ms = Column(Float, default=0.0, nullable=False)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime, nullable=True)

    provider = relationship("CloudProvider", back_populates="scans")
    owner = relationship("User", back_populates="scans")
    findings = relationship("SecurityFinding", back_populates="scan", cascade="all, delete-orphan")


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    provider = Column(String(50), nullable=False)
    resource = Column(String(255), nullable=False)
    rule_id = Column(String(80), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=False)
    severity = Column(String(30), nullable=False)  # Critical, High, Medium, Low
    status = Column(String(30), default="open", nullable=False)  # open, reviewed, resolved
    is_demo = Column(Boolean, default=True, nullable=False)
    detected_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    scan = relationship("Scan", back_populates="findings")


class ZeroTrustPolicy(Base):
    __tablename__ = "zero_trust_policies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), unique=True, nullable=False)
    description = Column(Text, nullable=False)
    rule_condition = Column(Text, nullable=False)
    effect = Column(String(20), nullable=False)  # ALLOW, DENY, REVIEW
    priority = Column(Integer, default=100, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    is_mandatory = Column(Boolean, default=False, nullable=False)
    cpu_cost = Column(Float, default=1.5, nullable=False)
    memory_mb = Column(Float, default=32.0, nullable=False)
    latency_ms = Column(Float, default=12.0, nullable=False)
    monthly_est_cost = Column(Float, default=45.0, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AccessDecision(Base):
    __tablename__ = "access_decisions"

    id = Column(Integer, primary_key=True, index=True)
    user_identity = Column(String(255), nullable=False)
    user_role = Column(String(80), nullable=False)
    auth_status = Column(String(50), nullable=False)
    resource = Column(String(255), nullable=False)
    action = Column(String(80), nullable=False)
    assigned_permissions = Column(String(255), nullable=False)
    resource_sensitivity = Column(String(50), nullable=False)
    decision = Column(String(20), nullable=False)  # ALLOW, DENY, REVIEW
    policy_name = Column(String(150), nullable=False)
    reason = Column(Text, nullable=False)
    conditions_checked = Column(Text, nullable=False)
    latency_ms = Column(Float, default=0.0, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(30), nullable=False)
    source = Column(String(80), nullable=False)
    message = Column(Text, nullable=False)
    is_read = Column(Boolean, default=False, nullable=False)
    is_acknowledged = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class OptimizationResult(Base):
    __tablename__ = "optimization_results"

    id = Column(Integer, primary_key=True, index=True)
    current_policy_name = Column(String(150), nullable=False)
    recommended_policy_name = Column(String(150), nullable=False)
    risk_score = Column(Float, nullable=False)
    latency_ms = Column(Float, nullable=False)
    estimated_monthly_cost = Column(Float, nullable=False)
    summary = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_email = Column(String(255), nullable=False)
    action = Column(String(120), nullable=False)
    resource = Column(String(255), nullable=False)
    decision = Column(String(50), nullable=True)
    severity = Column(String(30), default="Info", nullable=False)
    details = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ReportRecord(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    report_type = Column(String(80), nullable=False)
    format = Column(String(20), nullable=False)  # pdf, csv
    file_path = Column(String(500), nullable=False)
    generated_by = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class MetricSnapshot(Base):
    __tablename__ = "metric_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    cpu_usage_pct = Column(Float, nullable=True)
    memory_usage_pct = Column(Float, nullable=True)
    disk_usage_pct = Column(Float, nullable=True)
    network_sent_kbps = Column(Float, default=0.0, nullable=False)
    network_recv_kbps = Column(Float, default=0.0, nullable=False)
    api_avg_latency_ms = Column(Float, default=0.0, nullable=False)
    api_p95_latency_ms = Column(Float, default=0.0, nullable=False)
    request_count = Column(Integer, default=0, nullable=False)
    error_count = Column(Integer, default=0, nullable=False)
    error_rate_pct = Column(Float, default=0.0, nullable=False)


class SystemLog(Base):
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    request_id = Column(String(64), index=True, nullable=True)
    level = Column(String(30), default="INFO", index=True, nullable=False)  # CRITICAL, ERROR, WARNING, INFO, DEBUG
    category = Column(String(60), default="application", index=True, nullable=False)
    event_type = Column(String(120), nullable=False)
    service = Column(String(80), default="cloudguard-api", index=True, nullable=False)
    actor_email = Column(String(255), default="system", nullable=False)
    method = Column(String(16), nullable=True)
    path = Column(String(255), nullable=True)
    status_code = Column(Integer, nullable=True)
    latency_ms = Column(Float, nullable=True)
    client_ip = Column(String(80), nullable=True)
    message = Column(Text, nullable=False)
    details_json = Column(Text, nullable=True)


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), unique=True, nullable=False)
    metric_key = Column(String(80), nullable=False)
    operator = Column(String(10), default="gt", nullable=False)  # gt, gte, lt, lte
    threshold = Column(Float, nullable=False)
    severity = Column(String(30), default="High", nullable=False)  # Critical, High, Medium, Low
    description = Column(Text, nullable=True)
    is_enabled = Column(Boolean, default=True, nullable=False)
    cooldown_seconds = Column(Integer, default=300, nullable=False)
    notify_channels = Column(Boolean, default=True, nullable=False)
    last_triggered_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), nullable=False)
    channel_type = Column(String(40), nullable=False)  # webhook, slack, email_smtp
    target = Column(String(500), nullable=False)
    min_severity = Column(String(30), default="High", nullable=False)
    is_enabled = Column(Boolean, default=True, nullable=False)
    last_status = Column(String(80), nullable=True)
    last_sent_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class MonitoringIntegration(Base):
    __tablename__ = "monitoring_integrations"

    id = Column(Integer, primary_key=True, index=True)
    provider = Column(String(40), unique=True, index=True, nullable=False)  # aws, azure, gcp, prometheus, grafana, elasticsearch, logstash, kibana
    display_name = Column(String(120), nullable=False)
    config_json = Column(Text, nullable=True)  # Non-secret config (region, url, project_id, etc.)
    encrypted_credentials = Column(Text, nullable=True)  # Fernet-encrypted JSON secrets; never returned to client
    is_enabled = Column(Boolean, default=False, nullable=False)
    status = Column(String(40), default="not_configured", nullable=False)
    last_status_message = Column(Text, nullable=True)
    last_tested_at = Column(DateTime, nullable=True)
    last_synced_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class AlertHistory(Base):
    __tablename__ = "alert_history"

    id = Column(Integer, primary_key=True, index=True)
    dedup_key = Column(String(180), index=True, nullable=True)
    category = Column(String(80), default="infrastructure", index=True, nullable=False)
    title = Column(String(255), nullable=False)
    severity = Column(String(20), default="HIGH", index=True, nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    source = Column(String(100), default="observability_rule", nullable=False)
    description = Column(Text, nullable=False)
    status = Column(String(30), default="open", index=True, nullable=False)  # open, acknowledged, resolved
    occurrence_count = Column(Integer, default=1, nullable=False)
    acknowledged_by = Column(String(255), nullable=True)
    resolved_by = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)


class ServiceStatus(Base):
    __tablename__ = "service_status"

    id = Column(Integer, primary_key=True, index=True)
    service_name = Column(String(100), unique=True, index=True, nullable=False)
    category = Column(String(60), nullable=False)
    status = Column(String(40), nullable=False)
    latency_ms = Column(Float, nullable=True)
    detail = Column(Text, nullable=True)
    checked_at = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)


class MonitoringPreference(Base):
    __tablename__ = "monitoring_preferences"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String(255), unique=True, index=True, nullable=False)
    mode = Column(String(20), default="live", nullable=False)  # demo | live
    default_range = Column(String(20), default="1h", nullable=False)
    refresh_interval_sec = Column(Integer, default=15, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
