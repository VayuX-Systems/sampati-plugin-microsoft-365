use std::collections::BTreeMap;

use chrono::Utc;
use sampati_sdk::protocol::BoxFut;
use sampati_sdk::{
    redact_string, CollectContext, CollectionStatus, ConfigField, ConfigFieldType, EvidenceBatch,
    EvidenceRecord, HealthCheckResult, PermissionDecl, PlatformPlugin, PluginManifest, PluginType,
    RuntimeKind, V1_SCHEMA_VERSION,
};
use serde_json::{json, Map, Value};

use crate::client::M365Client;

pub const PLUGIN_ID: &str = "microsoft.m365";
pub const PLUGIN_VERSION: &str = "0.2.0";

#[allow(clippy::too_many_arguments)]
fn config_field(
    name: &str,
    label: &str,
    field_type: ConfigFieldType,
    description: &str,
    required: bool,
    secret: bool,
    default: Option<Value>,
    placeholder: Option<&str>,
    min_value: Option<i64>,
    max_value: Option<i64>,
) -> ConfigField {
    ConfigField {
        name: name.to_string(),
        label: label.to_string(),
        field_type,
        description: description.to_string(),
        required,
        secret,
        default,
        placeholder: placeholder.map(str::to_string),
        options: Vec::new(),
        min_value,
        max_value,
    }
}

pub fn get_manifest() -> PluginManifest {
    PluginManifest {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        id: PLUGIN_ID.to_string(),
        name: "Microsoft 365".to_string(),
        version: PLUGIN_VERSION.to_string(),
        plugin_type: PluginType::Platform,
        sdk_version: ">=0.1.0,<0.2.0".to_string(),
        entrypoint: "bin/sampati-plugin-microsoft-365".to_string(),
        command: vec!["./bin/sampati-plugin-microsoft-365".to_string()],
        runtime: Some(RuntimeKind::Binary),
        description: "Official Sampati platform plugin for Microsoft 365 — collects read-only MFA, user, Conditional Access, external sharing, and directory audit-log evidence via Microsoft Graph.".to_string(),
        author: "VayuX Systems LLP".to_string(),
        license: "MIT".to_string(),
        homepage: Some("https://github.com/VayuX-Systems/sampati-plugin-microsoft-365".to_string()),
        is_reference_fixture: false,
        permissions: vec![
            PermissionDecl {
                scope: "Organization.Read.All".to_string(),
                reason: "Read tenant metadata for health check and scoping.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "User.Read.All".to_string(),
                reason: "Inventory users, account status, guest accounts, and sign-in recency.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "UserAuthenticationMethod.Read.All".to_string(),
                reason: "Read MFA registration details for users and admins.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "Policy.Read.All".to_string(),
                reason: "Inspect Conditional Access policies for MFA and access controls.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "AuditLog.Read.All".to_string(),
                reason: "Verify directory audit logging and collect recent event metadata.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "SharePointTenantSettings.Read.All".to_string(),
                reason: "Inspect external sharing configuration in SharePoint Online.".to_string(),
                read_only: true,
            },
        ],
        allowed_hosts: vec![
            "graph.microsoft.com".to_string(),
            "login.microsoftonline.com".to_string(),
        ],
        provides_evidence_types: vec![
            "identity_config".to_string(),
            "access_control_config".to_string(),
            "logging_config".to_string(),
            "security_config".to_string(),
        ],
        requires_evidence_types: Vec::new(),
        provides_common_controls: Vec::new(),
        provides_controls: Vec::new(),
        mapping_file: None,
        common_controls_version: None,
        framework: None,
        framework_version: None,
        config_schema: vec![
            config_field(
                "tenant_id",
                "Entra Tenant ID",
                ConfigFieldType::String,
                "Directory (tenant) ID from Microsoft Entra ID.",
                true,
                false,
                None,
                Some("00000000-0000-0000-0000-000000000000"),
                None,
                None,
            ),
            config_field(
                "client_id",
                "App Registration Client ID",
                ConfigFieldType::String,
                "Application (client) ID for the read-only Entra ID app registration.",
                true,
                false,
                None,
                Some("11111111-1111-1111-1111-111111111111"),
                None,
                None,
            ),
            config_field(
                "graph_base_url",
                "Microsoft Graph Base URL",
                ConfigFieldType::Url,
                "Microsoft Graph v1.0 endpoint (defaults to global cloud).",
                false,
                false,
                Some(json!("https://graph.microsoft.com/v1.0")),
                None,
                None,
                None,
            ),
            config_field(
                "login_base_url",
                "Entra Login Base URL",
                ConfigFieldType::Url,
                "Microsoft identity platform endpoint.",
                false,
                false,
                Some(json!("https://login.microsoftonline.com")),
                None,
                None,
                None,
            ),
            config_field(
                "dormant_days",
                "Dormant Account Threshold (Days)",
                ConfigFieldType::Integer,
                "Flag enabled users with no sign-in beyond this many days.",
                false,
                false,
                Some(json!(90)),
                None,
                Some(7),
                Some(365),
            ),
            config_field(
                "client_secret",
                "App Registration Client Secret",
                ConfigFieldType::Secret,
                "Client secret for the read-only Entra ID app registration.",
                true,
                true,
                None,
                None,
                None,
                None,
            ),
        ],
    }
}

struct BuiltClient {
    client: M365Client,
    tenant_id: String,
    secret_values: Vec<String>,
}

/// JavaScript truthiness for JSON values (`Boolean(value)`).
fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// JavaScript `String(value)` for JSON values.
fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|entry| match entry {
                Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// JavaScript `String(config[name] ?? "")`, trimmed.
fn config_string_trimmed(ctx: &CollectContext, name: &str) -> String {
    match ctx.config.get(name) {
        None | Some(Value::Null) => String::new(),
        Some(value) => js_string(value).trim().to_string(),
    }
}

/// A base URL config value the way `normalizeBaseUrl` saw it: falsy values
/// fall back to the default, truthy values are stringified.
fn config_base_url(ctx: &CollectContext, name: &str) -> Option<String> {
    let value = ctx.config.get(name);
    if is_truthy(value) {
        value.map(js_string)
    } else {
        None
    }
}

fn build_client(ctx: &CollectContext) -> Result<BuiltClient, String> {
    let tenant_id = config_string_trimmed(ctx, "tenant_id");
    let client_id = config_string_trimmed(ctx, "client_id");
    let client_secret = ctx
        .secrets
        .get("client_secret")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    if tenant_id.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return Err("Missing required tenant_id, client_id, or client_secret".to_string());
    }
    let graph_base_url = config_base_url(ctx, "graph_base_url");
    let login_base_url = config_base_url(ctx, "login_base_url");
    let client = M365Client::new(
        tenant_id.clone(),
        client_id,
        client_secret.clone(),
        graph_base_url.as_deref(),
        login_base_url.as_deref(),
    )?;
    Ok(BuiltClient {
        client,
        tenant_id,
        secret_values: vec![client_secret],
    })
}

fn truncate(value: &str, max_len: usize) -> String {
    value.chars().take(max_len).collect()
}

/// Equivalent of the JavaScript SDK `sanitizeErrorMessage`: redact known
/// secrets and secret-shaped strings, then truncate to 1000 characters.
fn sanitize_error_message(message: &str, known_secrets: &[String]) -> String {
    let known: Vec<&str> = known_secrets.iter().map(String::as_str).collect();
    truncate(&redact_string(message, &known), 1000)
}

fn secret_values(ctx: &CollectContext) -> Vec<String> {
    ctx.secrets.values().cloned().collect()
}

/// The Rust SDK redacts every sensitive-named key regardless of value type,
/// while the JavaScript SDK only redacted string values. Derived evidence
/// fields must keep their type and value for evidence parity, so
/// non-string values are restored after sanitising. Nested strings stay
/// redacted exactly as the SDK left them.
fn restore_non_string_values(original: &Value, sanitized: &Value) -> Value {
    match (original, sanitized) {
        (Value::Object(original_map), Value::Object(sanitized_map)) => {
            let mut restored = Map::new();
            for (key, original_value) in original_map {
                let value = match sanitized_map.get(key) {
                    Some(sanitized_value) => {
                        restore_non_string_values(original_value, sanitized_value)
                    }
                    None => original_value.clone(),
                };
                restored.insert(key.clone(), value);
            }
            Value::Object(restored)
        }
        (Value::Array(original_items), Value::Array(sanitized_items)) => Value::Array(
            original_items
                .iter()
                .zip(sanitized_items.iter())
                .map(|(original_item, sanitized_item)| {
                    restore_non_string_values(original_item, sanitized_item)
                })
                .collect(),
        ),
        (Value::String(_), sanitized_value) => sanitized_value.clone(),
        (original_value, _) => original_value.clone(),
    }
}

fn sanitize_payload(ctx: &CollectContext, payload: &Value) -> Value {
    restore_non_string_values(payload, &ctx.sanitize(payload))
}

/// JavaScript `Number(value)` for the JSON value shapes config can carry.
fn js_number(value: &Value) -> f64 {
    match value {
        Value::Bool(flag) => {
            if *flag {
                1.0
            } else {
                0.0
            }
        }
        Value::Number(number) => number.as_f64().unwrap_or(f64::NAN),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                0.0
            } else {
                trimmed.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        _ => f64::NAN,
    }
}

/// `Math.max(7, Math.min(365, Number(dormant_days ?? 90)))`. JavaScript
/// propagates NaN through both, which leaves the dormant cutoff NaN and
/// therefore counts no dormant accounts.
fn dormant_days(ctx: &CollectContext) -> f64 {
    let days = match ctx.config.get("dormant_days") {
        None | Some(Value::Null) => 90.0,
        Some(value) => js_number(value),
    };
    // f64::clamp returns NaN for a NaN input, matching Math.max/Math.min.
    days.clamp(7.0, 365.0)
}

/// JavaScript `Date.parse` for the ISO 8601 timestamps Microsoft Graph
/// returns in `signInActivity.lastSignInDateTime`. Unparseable values are
/// NaN in JavaScript and never count as dormant.
fn parse_date_ms(value: &Value) -> Option<i64> {
    let text = js_string(value);
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(text.trim()) {
        return Some(parsed.timestamp_millis());
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"] {
        if let Ok(parsed) = chrono::NaiveDateTime::parse_from_str(text.trim(), format) {
            return Some(parsed.and_utc().timestamp_millis());
        }
    }
    None
}

fn value_to_map(value: Value) -> BTreeMap<String, Value> {
    match value {
        Value::Object(map) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

/// JavaScript object spread: start from the raw fields, then apply the
/// derived normalized fields on top.
fn spread_with(raw: &Value, extra: Value) -> Value {
    let mut merged = match raw {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    if let Value::Object(extra_map) = extra {
        for (key, value) in extra_map {
            merged.insert(key, value);
        }
    }
    Value::Object(merged)
}

fn build_record(
    evidence_type: &str,
    resource_id: &str,
    resource_name: &str,
    collection_status: CollectionStatus,
    collection_error: Option<String>,
    raw: Value,
    normalized: Value,
) -> EvidenceRecord {
    EvidenceRecord {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        evidence_type: truncate(evidence_type, 128),
        resource_id: truncate(resource_id, 256),
        resource_name: truncate(resource_name, 256),
        source_plugin_id: truncate(PLUGIN_ID, 128),
        collection_status,
        collected_at: Utc::now(),
        raw: value_to_map(raw),
        normalized: value_to_map(normalized),
        collection_error: collection_error.map(|error| truncate(&error, 1000)),
        content_hash: None,
    }
    .with_computed_hash()
}

/// First entry of a Graph `value` array, if present.
fn first_value_item(data: Option<&Value>) -> Option<Value> {
    data.and_then(|value| value.get("value"))
        .and_then(Value::as_array)
        .and_then(|items| items.first().cloned())
}

/// `item[field] ?? fallback`: missing or null fields fall back, every
/// other value is kept as-is.
fn field_or(item: Option<&Value>, field: &str, fallback: Value) -> Value {
    match item.and_then(|value| value.get(field)) {
        None | Some(Value::Null) => fallback,
        Some(value) => value.clone(),
    }
}

async fn do_health_check(ctx: &CollectContext) -> Result<HealthCheckResult, String> {
    let built = build_client(ctx)?;
    let org_response = built
        .client
        .get_organization()
        .await
        .map_err(|err| err.to_string())?;
    let org = first_value_item(org_response.data.as_ref());
    let display_name = field_or(org.as_ref(), "displayName", Value::Null);
    let org_label = if display_name.is_null() {
        built.tenant_id.clone()
    } else {
        js_string(&display_name)
    };
    let mut details = BTreeMap::new();
    details.insert(
        "tenant_id".to_string(),
        field_or(org.as_ref(), "id", json!(built.tenant_id)),
    );
    details.insert("display_name".to_string(), display_name);
    Ok(HealthCheckResult {
        ok: true,
        message: format!("Connected to Microsoft 365 tenant '{org_label}'"),
        details,
    })
}

async fn do_collect(ctx: &CollectContext) -> Result<EvidenceBatch, String> {
    let built = build_client(ctx)?;
    let dormant_cutoff_ms =
        Utc::now().timestamp_millis() as f64 - dormant_days(ctx) * 24.0 * 60.0 * 60.0 * 1000.0;
    let mut records: Vec<EvidenceRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    let org_response = built
        .client
        .get_organization()
        .await
        .map_err(|err| err.to_string())?;
    let org = first_value_item(org_response.data.as_ref());
    let org_name = field_or(org.as_ref(), "displayName", json!(built.tenant_id));
    let org_label = js_string(&org_name);

    let users = built
        .client
        .list_users()
        .await
        .map_err(|err| err.to_string())?;
    let enabled_members: Vec<&Value> = users
        .iter()
        .filter(|user| {
            is_truthy(user.get("accountEnabled"))
                && user.get("userType").and_then(Value::as_str) != Some("Guest")
        })
        .collect();
    let guest_count = users
        .iter()
        .filter(|user| user.get("userType").and_then(Value::as_str) == Some("Guest"))
        .count();
    let dormant_count = enabled_members
        .iter()
        .filter(|user| {
            let last = user
                .get("signInActivity")
                .and_then(|activity| activity.get("lastSignInDateTime"));
            match last {
                Some(value) if is_truthy(Some(value)) => {
                    parse_date_ms(value).is_some_and(|last_ms| (last_ms as f64) < dormant_cutoff_ms)
                }
                _ => false,
            }
        })
        .count();

    // 1. Identity: MFA registration and Conditional Access.
    let mut id_status = CollectionStatus::Complete;
    let mut id_errs: Vec<String> = Vec::new();
    let mut mfa_registered_count: Option<usize> = None;
    let mut admin_mfa_ok = false;
    match built.client.list_mfa_registrations().await {
        Ok(response) => {
            let registrations = response
                .data
                .as_ref()
                .and_then(|data| data.get("value"))
                .and_then(Value::as_array);
            if response.ok {
                if let Some(registrations) = registrations {
                    mfa_registered_count = Some(
                        registrations
                            .iter()
                            .filter(|entry| is_truthy(entry.get("isMfaRegistered")))
                            .count(),
                    );
                    let admins: Vec<&Value> = registrations
                        .iter()
                        .filter(|entry| is_truthy(entry.get("isAdmin")))
                        .collect();
                    admin_mfa_ok = admins.is_empty()
                        || admins
                            .iter()
                            .all(|admin| is_truthy(admin.get("isMfaRegistered")));
                } else {
                    id_status = CollectionStatus::Partial;
                    if id_errs.is_empty() {
                        id_errs.push(format!("MFA report HTTP {}", response.status));
                    }
                }
            } else {
                id_status = CollectionStatus::Partial;
                if id_errs.is_empty() {
                    id_errs.push(format!("MFA report HTTP {}", response.status));
                }
            }
        }
        Err(err) => {
            id_status = CollectionStatus::Partial;
            id_errs.push(sanitize_error_message(
                &err.to_string(),
                &built.secret_values,
            ));
        }
    }

    let mut ca_enabled_count: Option<usize> = None;
    match built.client.list_conditional_access_policies().await {
        Ok(response) => {
            if response.ok {
                if let Some(policies) = response
                    .data
                    .as_ref()
                    .and_then(|data| data.get("value"))
                    .and_then(Value::as_array)
                {
                    ca_enabled_count = Some(
                        policies
                            .iter()
                            .filter(|policy| {
                                policy.get("state").and_then(Value::as_str) == Some("enabled")
                            })
                            .count(),
                    );
                }
            } else {
                id_status = CollectionStatus::Partial;
                id_errs.push(format!("Conditional Access HTTP {}", response.status));
            }
        }
        Err(err) => {
            id_status = CollectionStatus::Partial;
            id_errs.push(sanitize_error_message(
                &err.to_string(),
                &built.secret_values,
            ));
            id_errs.push("Conditional Access HTTP 500".to_string());
        }
    }

    let id_error = if id_errs.is_empty() {
        None
    } else {
        Some(id_errs.join("; "))
    };
    if let Some(error) = &id_error {
        errors.push(format!("Identity: {error}"));
    }

    let id_raw = sanitize_payload(
        ctx,
        &json!({
            "tenant_id": built.tenant_id,
            "organization_name": org_name,
            "total_users": users.len(),
            "enabled_member_count": enabled_members.len(),
            "guest_user_count": guest_count,
            "dormant_account_count": dormant_count,
            "mfa_registered_count": mfa_registered_count,
            "conditional_access_enabled_count": ca_enabled_count,
        }),
    );
    records.push(build_record(
        "identity_config",
        &format!("m365:tenant:{}:identity", built.tenant_id),
        &format!("{org_label} identity & MFA"),
        id_status.clone(),
        id_error,
        id_raw.clone(),
        spread_with(
            &id_raw,
            json!({
                "mfa_enabled_for_admins": admin_mfa_ok,
                "account_inventory_current": true,
                "dormant_account_count": dormant_count,
                "identity_lifecycle_managed": dormant_count == 0,
                "authentication_policy_enforced": ca_enabled_count.unwrap_or(0) > 0 && admin_mfa_ok,
            }),
        ),
    ));

    // 2. Access control: SharePoint external sharing.
    let mut sp_status = CollectionStatus::Complete;
    let mut sp_error: Option<String> = None;
    let mut sharing_capability = Value::Null;
    match built.client.get_sharepoint_settings().await {
        Ok(response) => {
            if response.ok && is_truthy(response.data.as_ref()) {
                sharing_capability = field_or(
                    response.data.as_ref(),
                    "sharingCapability",
                    json!("unknown"),
                );
            } else {
                sp_status = CollectionStatus::Partial;
                let error = sp_error
                    .take()
                    .unwrap_or_else(|| format!("SharePoint settings HTTP {}", response.status));
                errors.push(format!("Sharing: {error}"));
                sp_error = Some(error);
            }
        }
        Err(err) => {
            sp_status = CollectionStatus::Partial;
            let error = sanitize_error_message(&err.to_string(), &built.secret_values);
            errors.push(format!("Sharing: {error}"));
            sp_error = Some(error);
        }
    }

    let ac_raw = sanitize_payload(
        ctx,
        &json!({
            "tenant_id": built.tenant_id,
            "sharepoint_sharing_capability": sharing_capability,
            "guest_user_count": guest_count,
            "conditional_access_enabled_count": ca_enabled_count,
        }),
    );
    records.push(build_record(
        "access_control_config",
        &format!("m365:tenant:{}:access", built.tenant_id),
        &format!("{org_label} access & external sharing"),
        sp_status.clone(),
        sp_error,
        ac_raw.clone(),
        spread_with(
            &ac_raw,
            json!({
                "least_privilege_enforced": matches!(
                    sharing_capability.as_str(),
                    Some("disabled") | Some("existingExternalUserSharingOnly")
                ),
                "access_control_policy_enforced": ca_enabled_count.unwrap_or(0) > 0,
            }),
        ),
    ));

    // 3. Logging: directory audit logs.
    let mut log_status = CollectionStatus::Complete;
    let mut log_error: Option<String> = None;
    let mut audit_events_count: Option<usize> = None;
    let mut audit_ok = false;
    match built.client.list_directory_audits().await {
        Ok(response) => {
            audit_ok = response.ok;
            let events = response
                .data
                .as_ref()
                .and_then(|data| data.get("value"))
                .and_then(Value::as_array);
            if response.ok {
                if let Some(events) = events {
                    audit_events_count = Some(events.len());
                } else {
                    log_status = CollectionStatus::Partial;
                    let error = log_error
                        .take()
                        .unwrap_or_else(|| format!("Directory audits HTTP {}", response.status));
                    errors.push(format!("AuditLogs: {error}"));
                    log_error = Some(error);
                }
            } else {
                log_status = CollectionStatus::Partial;
                let error = log_error
                    .take()
                    .unwrap_or_else(|| format!("Directory audits HTTP {}", response.status));
                errors.push(format!("AuditLogs: {error}"));
                log_error = Some(error);
            }
        }
        Err(err) => {
            log_status = CollectionStatus::Partial;
            let error = sanitize_error_message(&err.to_string(), &built.secret_values);
            errors.push(format!("AuditLogs: {error}"));
            log_error = Some(error);
        }
    }

    let log_raw = sanitize_payload(
        ctx,
        &json!({
            "tenant_id": built.tenant_id,
            "recent_directory_audit_event_count": audit_events_count,
        }),
    );
    records.push(build_record(
        "logging_config",
        &format!("m365:tenant:{}:audit-logs", built.tenant_id),
        &format!("{org_label} directory audit logs"),
        log_status.clone(),
        log_error,
        log_raw.clone(),
        spread_with(
            &log_raw,
            json!({
                "central_logging_active": audit_ok,
                "security_monitoring_active": audit_ok,
                "logs_available_for_monitoring": audit_ok,
            }),
        ),
    ));

    // 4. Rolled-up security posture.
    let posture_status = if [id_status, sp_status, log_status].contains(&CollectionStatus::Partial)
    {
        CollectionStatus::Partial
    } else {
        CollectionStatus::Complete
    };
    records.push(build_record(
        "security_config",
        &format!("m365:tenant:{}:posture", built.tenant_id),
        &format!("{org_label} security posture"),
        posture_status,
        None,
        sanitize_payload(
            ctx,
            &json!({
                "tenant_id": built.tenant_id,
                "admin_mfa_enforced": admin_mfa_ok,
                "audit_logging_active": audit_ok,
                "conditional_access_enabled_count": ca_enabled_count,
                "sharepoint_sharing_capability": sharing_capability,
            }),
        ),
        json!({
            "mfa_enabled_for_admins": admin_mfa_ok,
            "security_logging_enabled": audit_ok,
            "log_monitoring_enabled": audit_ok,
            "access_control_enabled": ca_enabled_count.unwrap_or(0) > 0,
        }),
    ));

    let status = if records
        .iter()
        .any(|record| record.collection_status == CollectionStatus::Partial)
    {
        CollectionStatus::Partial
    } else {
        CollectionStatus::Complete
    };
    Ok(EvidenceBatch {
        status,
        records,
        errors,
    })
}

pub struct M365Plugin;

impl PlatformPlugin for M365Plugin {
    fn manifest(&self) -> PluginManifest {
        get_manifest()
    }

    fn health_check<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, HealthCheckResult> {
        Box::pin(async move {
            match do_health_check(context).await {
                Ok(result) => Ok(result),
                Err(message) => Ok(HealthCheckResult {
                    ok: false,
                    message: sanitize_error_message(&message, &secret_values(context)),
                    details: BTreeMap::new(),
                }),
            }
        })
    }

    fn collect<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, EvidenceBatch> {
        Box::pin(async move {
            // The Rust protocol server does not redact plugin errors, so
            // sanitise here exactly as the JavaScript server wrapper did.
            do_collect(context)
                .await
                .map_err(|message| sanitize_error_message(&message, &secret_values(context)))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sampati_sdk::find_secret_leaks;

    use super::*;
    use crate::client::test_support::spawn_mock_server;

    const SECRET: &str = "m365-test-client-secret-99999";
    const TOKEN: &str = "tok-mock-123";

    fn make_context(config: Value, secrets: &[(&str, &str)]) -> CollectContext {
        CollectContext {
            instance_id: "default".to_string(),
            org_id: "default".to_string(),
            entity_id: "default".to_string(),
            config: value_to_map(config),
            secrets: secrets
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect::<HashMap<_, _>>(),
        }
    }

    fn mock_config(base_url: &str) -> Value {
        json!({
            "tenant_id": "tid-1",
            "client_id": "cid-1",
            "graph_base_url": format!("{base_url}/v1.0"),
            "login_base_url": base_url,
        })
    }

    fn mock_m365(deny_sharepoint: bool) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let recent_sign_in = Utc::now().to_rfc3339();
        spawn_mock_server(move |path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, json!({ "access_token": TOKEN }).to_string())
            } else if path.contains("/organization") {
                (
                    200,
                    json!({ "value": [{ "id": "tid-1", "displayName": "Acme Pvt Ltd" }] })
                        .to_string(),
                )
            } else if path.contains("/users?") {
                (
                    200,
                    json!({
                        "value": [
                            {
                                "id": "u1",
                                "userType": "Member",
                                "accountEnabled": true,
                                "signInActivity": { "lastSignInDateTime": recent_sign_in },
                            },
                            { "id": "u2", "userType": "Guest", "accountEnabled": true },
                        ]
                    })
                    .to_string(),
                )
            } else if path.contains("/userRegistrationDetails") {
                (
                    200,
                    json!({ "value": [{ "isAdmin": true, "isMfaRegistered": true }] }).to_string(),
                )
            } else if path.contains("/conditionalAccess/policies") {
                (
                    200,
                    json!({ "value": [{ "state": "enabled" }] }).to_string(),
                )
            } else if path.contains("/admin/sharepoint/settings") {
                if deny_sharepoint {
                    (403, "Forbidden".to_string())
                } else {
                    (
                        200,
                        json!({ "sharingCapability": "existingExternalUserSharingOnly" })
                            .to_string(),
                    )
                }
            } else if path.contains("/auditLogs/directoryAudits") {
                (
                    200,
                    json!({ "value": [{ "id": "ev1" }, { "id": "ev2" }] }).to_string(),
                )
            } else {
                (404, "Not found".to_string())
            }
        })
    }

    #[test]
    fn manifest_has_read_only_graph_scopes_and_no_secret_defaults() {
        let manifest = M365Plugin.manifest();
        assert_eq!(manifest.id, "microsoft.m365");
        assert_eq!(manifest.version, "0.2.0");
        assert_eq!(manifest.runtime, Some(RuntimeKind::Binary));
        assert_eq!(manifest.entrypoint, "bin/sampati-plugin-microsoft-365");
        assert_eq!(manifest.command, vec!["./bin/sampati-plugin-microsoft-365"]);
        assert_eq!(
            manifest.allowed_hosts,
            vec!["graph.microsoft.com", "login.microsoftonline.com"]
        );
        assert!(manifest.permissions.iter().all(|p| p.read_only));
        let scopes: Vec<&str> = manifest
            .permissions
            .iter()
            .map(|p| p.scope.as_str())
            .collect();
        assert_eq!(
            scopes,
            vec![
                "Organization.Read.All",
                "User.Read.All",
                "UserAuthenticationMethod.Read.All",
                "Policy.Read.All",
                "AuditLog.Read.All",
                "SharePointTenantSettings.Read.All",
            ]
        );
        assert!(manifest
            .config_schema
            .iter()
            .filter(|field| field.secret)
            .all(|field| field.default.is_none()));
        let tenant = manifest
            .config_schema
            .iter()
            .find(|field| field.name == "tenant_id")
            .expect("tenant field");
        assert_eq!(
            tenant.placeholder.as_deref(),
            Some("00000000-0000-0000-0000-000000000000")
        );
        let dormant = manifest
            .config_schema
            .iter()
            .find(|field| field.name == "dormant_days")
            .expect("dormant field");
        assert_eq!(dormant.default, Some(json!(90)));
        assert_eq!(dormant.min_value, Some(7));
        assert_eq!(dormant.max_value, Some(365));
    }

    #[tokio::test]
    async fn collect_emits_complete_m365_evidence_without_secret_leaks() {
        let (base_url, requests) = mock_m365(false);
        let context = make_context(mock_config(&base_url), &[("client_secret", SECRET)]);
        let batch = M365Plugin
            .collect(&context)
            .await
            .expect("collect succeeds");
        assert_eq!(batch.status, CollectionStatus::Complete);
        assert_eq!(batch.records.len(), 4);
        assert!(batch.errors.is_empty());
        let serialized = serde_json::to_string(&batch).expect("serialize batch");
        assert!(!serialized.contains(SECRET));
        assert!(!serialized.contains(TOKEN));
        for record in &batch.records {
            let hash = record.content_hash.as_deref().expect("content hash");
            assert_eq!(hash.len(), 64);
            assert!(hash
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            let record_value = serde_json::to_value(record).expect("serialize record");
            assert_eq!(
                find_secret_leaks(&record_value, &[SECRET, TOKEN]),
                Vec::<String>::new()
            );
        }
        let identity = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "identity_config")
            .expect("identity record");
        assert_eq!(identity.resource_id, "m365:tenant:tid-1:identity");
        assert_eq!(identity.resource_name, "Acme Pvt Ltd identity & MFA");
        assert_eq!(identity.raw.get("total_users"), Some(&json!(2)));
        assert_eq!(identity.raw.get("enabled_member_count"), Some(&json!(1)));
        assert_eq!(identity.raw.get("guest_user_count"), Some(&json!(1)));
        assert_eq!(identity.raw.get("dormant_account_count"), Some(&json!(0)));
        assert_eq!(identity.raw.get("mfa_registered_count"), Some(&json!(1)));
        assert_eq!(
            identity.raw.get("conditional_access_enabled_count"),
            Some(&json!(1))
        );
        assert_eq!(
            identity.normalized.get("mfa_enabled_for_admins"),
            Some(&json!(true))
        );
        assert_eq!(
            identity.normalized.get("identity_lifecycle_managed"),
            Some(&json!(true))
        );
        assert_eq!(
            identity.normalized.get("authentication_policy_enforced"),
            Some(&json!(true))
        );
        let access = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "access_control_config")
            .expect("access record");
        assert_eq!(
            access.raw.get("sharepoint_sharing_capability"),
            Some(&json!("existingExternalUserSharingOnly"))
        );
        assert_eq!(
            access.normalized.get("least_privilege_enforced"),
            Some(&json!(true))
        );
        let logging = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "logging_config")
            .expect("logging record");
        assert_eq!(
            logging.raw.get("recent_directory_audit_event_count"),
            Some(&json!(2))
        );
        assert_eq!(
            logging.normalized.get("central_logging_active"),
            Some(&json!(true))
        );
        let posture = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "security_config")
            .expect("posture record");
        assert_eq!(posture.collection_status, CollectionStatus::Complete);
        assert_eq!(posture.collection_error, None);
        assert_eq!(
            posture.normalized.get("access_control_enabled"),
            Some(&json!(true))
        );
        // The token request carried the client credentials form body, and
        // every Graph request carried the bearer token.
        let recorded = requests.lock().expect("requests");
        assert!(recorded.iter().any(|request| {
            request.contains("/tid-1/oauth2/v2.0/token")
                && request.contains("grant_type=client_credentials")
        }));
        assert!(recorded
            .iter()
            .filter(|request| request.contains("/v1.0/"))
            .all(|request| request.contains(&format!("authorization: Bearer {TOKEN}"))));
    }

    #[tokio::test]
    async fn collect_marks_partial_when_sharepoint_settings_are_denied() {
        let (base_url, _requests) = mock_m365(true);
        let context = make_context(mock_config(&base_url), &[("client_secret", SECRET)]);
        let batch = M365Plugin
            .collect(&context)
            .await
            .expect("collect succeeds");
        assert_eq!(batch.status, CollectionStatus::Partial);
        let access = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "access_control_config")
            .expect("access record");
        assert_eq!(access.collection_status, CollectionStatus::Partial);
        assert_eq!(
            access.collection_error.as_deref(),
            Some("SharePoint settings HTTP 403")
        );
        assert_eq!(
            access.raw.get("sharepoint_sharing_capability"),
            Some(&Value::Null)
        );
        assert!(batch
            .errors
            .contains(&"Sharing: SharePoint settings HTTP 403".to_string()));
        let posture = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "security_config")
            .expect("posture record");
        assert_eq!(posture.collection_status, CollectionStatus::Partial);
    }

    #[tokio::test]
    async fn health_check_reports_tenant_and_missing_config() {
        let (base_url, _requests) = mock_m365(false);
        let context = make_context(mock_config(&base_url), &[("client_secret", SECRET)]);
        let result = M365Plugin
            .health_check(&context)
            .await
            .expect("health check result");
        assert!(result.ok);
        assert_eq!(
            result.message,
            "Connected to Microsoft 365 tenant 'Acme Pvt Ltd'"
        );
        assert_eq!(result.details.get("tenant_id"), Some(&json!("tid-1")));
        assert_eq!(
            result.details.get("display_name"),
            Some(&json!("Acme Pvt Ltd"))
        );

        let missing = make_context(json!({}), &[]);
        let result = M365Plugin
            .health_check(&missing)
            .await
            .expect("health check result");
        assert!(!result.ok);
        assert_eq!(
            result.message,
            "Missing required tenant_id, client_id, or client_secret"
        );
    }

    #[tokio::test]
    async fn collect_counts_dormant_users_and_marks_identity_partial_on_denied_reports() {
        let old_sign_in = (Utc::now() - chrono::Duration::days(200)).to_rfc3339();
        let (base_url, _requests) = spawn_mock_server(move |path| {
            if path.contains("/oauth2/v2.0/token") {
                (200, json!({ "access_token": TOKEN }).to_string())
            } else if path.contains("/organization") {
                (
                    200,
                    json!({ "value": [{ "id": "tid-1", "displayName": "Acme Pvt Ltd" }] })
                        .to_string(),
                )
            } else if path.contains("/users?") {
                (
                    200,
                    json!({
                        "value": [{
                            "id": "u1",
                            "userType": "Member",
                            "accountEnabled": true,
                            "signInActivity": { "lastSignInDateTime": old_sign_in },
                        }]
                    })
                    .to_string(),
                )
            } else if path.contains("/admin/sharepoint/settings") {
                (200, json!({ "sharingCapability": "disabled" }).to_string())
            } else if path.contains("/auditLogs/directoryAudits") {
                (200, json!({ "value": [] }).to_string())
            } else {
                // MFA registration report and Conditional Access denied.
                (403, "Forbidden".to_string())
            }
        });
        let context = make_context(mock_config(&base_url), &[("client_secret", SECRET)]);
        let batch = M365Plugin
            .collect(&context)
            .await
            .expect("collect succeeds");
        assert_eq!(batch.status, CollectionStatus::Partial);
        let identity = batch
            .records
            .iter()
            .find(|record| record.evidence_type == "identity_config")
            .expect("identity record");
        assert_eq!(identity.collection_status, CollectionStatus::Partial);
        assert_eq!(identity.raw.get("dormant_account_count"), Some(&json!(1)));
        assert_eq!(identity.raw.get("mfa_registered_count"), Some(&Value::Null));
        assert_eq!(
            identity.raw.get("conditional_access_enabled_count"),
            Some(&Value::Null)
        );
        assert_eq!(
            identity.normalized.get("mfa_enabled_for_admins"),
            Some(&json!(false))
        );
        assert_eq!(
            identity.normalized.get("identity_lifecycle_managed"),
            Some(&json!(false))
        );
        assert_eq!(
            identity.collection_error.as_deref(),
            Some("MFA report HTTP 403; Conditional Access HTTP 403")
        );
        assert!(batch
            .errors
            .contains(&"Identity: MFA report HTTP 403; Conditional Access HTTP 403".to_string()));
    }

    #[tokio::test]
    async fn collect_rejects_missing_secret_and_bad_base_url() {
        let missing = make_context(json!({ "tenant_id": "tid-1", "client_id": "cid-1" }), &[]);
        let err = M365Plugin
            .collect(&missing)
            .await
            .expect_err("missing secret must fail");
        assert_eq!(
            err,
            "Missing required tenant_id, client_id, or client_secret"
        );

        let bad_url = make_context(
            json!({
                "tenant_id": "tid-1",
                "client_id": "cid-1",
                "graph_base_url": "ftp://graph.microsoft.com/v1.0",
            }),
            &[("client_secret", SECRET)],
        );
        let result = M365Plugin
            .health_check(&bad_url)
            .await
            .expect("health check result");
        assert!(!result.ok);
        assert_eq!(result.message, "Unsupported URL protocol 'ftp:'");
    }

    #[test]
    fn dormant_days_clamps_like_javascript() {
        let context = make_context(json!({}), &[]);
        assert_eq!(dormant_days(&context), 90.0);
        let context = make_context(json!({ "dormant_days": 3 }), &[]);
        assert_eq!(dormant_days(&context), 7.0);
        let context = make_context(json!({ "dormant_days": 900 }), &[]);
        assert_eq!(dormant_days(&context), 365.0);
        let context = make_context(json!({ "dormant_days": "30" }), &[]);
        assert_eq!(dormant_days(&context), 30.0);
        let context = make_context(json!({ "dormant_days": "abc" }), &[]);
        assert!(dormant_days(&context).is_nan());
    }

    #[test]
    fn sanitize_error_message_redacts_client_secret() {
        let message = format!("auth failed for {SECRET}");
        let sanitized = sanitize_error_message(&message, &[SECRET.to_string()]);
        assert!(!sanitized.contains(SECRET));
        assert!(sanitized.contains("[REDACTED]"));
    }
}
