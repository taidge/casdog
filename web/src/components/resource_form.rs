use crate::{resources::ResourceConfig, ui::*};
use glory::prelude::*;
use serde_json::{Value, json};
#[derive(Clone)]
struct SelectOption {
    value: String,
    label: String,
}
#[derive(Clone)]
pub struct FieldDef {
    key: &'static str,
    label: &'static str,
    kind: FieldKind,
    required: bool,
}

#[derive(Clone)]
enum FieldKind {
    Text,
    TextArea,
    Password,
    SecondaryCredential,
    ProviderContent,
    Number,
    Toggle,
    Json,
    Select(Vec<SelectOption>),
    Tags,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Draft {
    pub value: Value,
    invalid: std::collections::BTreeMap<String, (String, String)>,
    raw: Option<String>,
    pub revision: u64,
}
impl Draft {
    pub fn new(value: Value) -> Self {
        Self {
            value,
            invalid: Default::default(),
            raw: None,
            revision: 0,
        }
    }
    pub fn replace(&mut self, value: Value) {
        *self = Self {
            revision: self.revision + 1,
            ..Self::new(value)
        };
    }
    fn field(&mut self, key: &str, result: std::result::Result<Value, (String, String)>) {
        self.revision += 1;
        match result {
            Ok(value) => {
                self.invalid.remove(key);
                self.value[key] = value;
            }
            Err(error) => {
                self.invalid.insert(key.into(), error);
            }
        }
    }
    pub fn payload(&self) -> std::result::Result<Value, String> {
        if let Some((_, message)) = self.invalid.values().next() {
            return Err(message.clone());
        }
        let value = match &self.raw {
            Some(raw) => serde_json::from_str(raw).map_err(|e| e.to_string())?,
            None => self.value.clone(),
        };
        if !value.is_object() {
            return Err("Expected a resource object".into());
        }
        Ok(value)
    }
}
pub fn reset(editor: Cage<Draft>, value: Value) {
    let mut state = editor.get();
    state.replace(value);
    editor.set(state);
}
fn update(editor: Cage<Draft>, key: &str, value: Value, message: Cage<String>) {
    let mut state = editor.get();
    state.field(key, Ok(value));
    message.set(
        state
            .invalid
            .values()
            .next()
            .map(|e| e.1.clone())
            .unwrap_or_default(),
    );
    editor.set(state);
}
fn read(editor: Cage<Draft>, key: &str) -> Value {
    editor.get().value[key].clone()
}
fn cloud_directory(editor: Cage<Draft>) -> bool {
    matches!(
        read(editor, "type").as_str(),
        Some("Azure AD" | "Google Workspace")
    )
}
fn cloud_label(editor: Cage<Draft>, key: &str) -> Option<&'static str> {
    match (read(editor, "type").as_str(), key) {
        (Some("Azure AD"), "host") => Some("Azure tenant ID / domain"),
        (Some("Azure AD"), "user") => Some("Azure client ID"),
        (Some("Azure AD"), "password") => Some("Azure client secret"),
        (Some("Google Workspace"), "host") => Some("Delegated administrator email"),
        (Some("Google Workspace"), "user") => Some("Service account email"),
        (Some("Google Workspace"), "password") => Some("Service account JSON"),
        (Some("Azure AD" | "Google Workspace"), "database") => {
            Some("Cloud transport options (JSON)")
        }
        _ => None,
    }
}
fn custom_delivery(editor: Cage<Draft>) -> bool {
    let kind = read(editor, "type")
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .replace([' ', '-', '_'], "");
    matches!(
        read(editor, "category").as_str(),
        Some("Email" | "Notification")
    ) && kind.starts_with("customhttp")
        || read(editor, "category") == "SMS"
            && matches!(
                kind.as_str(),
                "http" | "customhttp" | "customhttpsms" | "generic"
            )
}
fn provider_field_visible(editor: Cage<Draft>, key: &str) -> bool {
    let category = read(editor, "category");
    let category = category.as_str().unwrap_or("");
    match key {
        "custom_auth_url" | "custom_token_url" | "custom_user_info_url" | "custom_logo" => {
            category == "OAuth"
        }
        "user_mapping" => {
            category == "OAuth" || custom_delivery(editor) && matches!(category, "Email" | "SMS")
        }
        "method" => matches!(category, "OAuth" | "SAML") || custom_delivery(editor),
        "issuer_url" => {
            matches!(category, "OAuth" | "SAML")
                || custom_delivery(editor) && matches!(category, "Email" | "SMS")
        }
        "client_id2" => matches!(category, "Email" | "OAuth" | "Payment" | "Notification"),
        "client_secret2" => matches!(category, "Email" | "OAuth" | "Payment" | "Notification"),
        "host" | "port" => matches!(category, "Email" | "LDAP"),
        "disable_ssl" => {
            category == "LDAP"
                || category == "Email"
                    && read(editor, "ssl_mode")
                        .as_str()
                        .is_none_or(|v| v.is_empty())
        }
        "ssl_mode" => {
            category == "Email" && matches!(read(editor, "type").as_str(), Some("SMTP" | "SUBMAIL"))
        }
        "receiver" => matches!(category, "Email" | "SMS" | "Notification"),
        "title" => matches!(category, "Email" | "SMS" | "Notification"),
        "app_id" | "sign_name" | "template_code" => category == "SMS",
        "region_id" => matches!(category, "Storage" | "SMS"),
        "domain" => {
            category == "Storage"
                || (category == "OAuth"
                    && matches!(read(editor, "type").as_str(), Some("Okta" | "OIDC")))
        }
        "bucket" | "path_prefix" => category == "Storage",
        "cert" => category == "SAML",
        "http_headers" => matches!(category, "OAuth" | "Notification" | "Email" | "SMS"),
        _ => true,
    }
}
pub fn form(config: ResourceConfig, editor: Cage<Draft>, message: Cage<String>) -> Element {
    boxed(widget(move |scope| {
        let raw = scope.bond(move || editor.get().raw.is_some());
        let mut widgets: Vec<Element> = Vec::new();
        for field in fields_for_resource(config.slug) {
            let key = field.key;
            let name = field.label;
            let accessible = scope.bond(move || {
                if config.slug == "syncers" && cloud_directory(editor) {
                    cloud_label(editor, key).unwrap_or(name).to_string()
                } else if config.slug == "syncers"
                    && matches!(
                        read(editor, "type").as_str(),
                        Some("LDAP" | "Active Directory")
                    )
                {
                    match key {
                        "database" => "Base DN",
                        "table" => "LDAP search filter",
                        "user" => "Bind DN",
                        "password" => "Bind password",
                        _ => name,
                    }
                    .to_string()
                } else if config.slug == "providers" {
                    match (key, read(editor, "category").as_str()) {
                        ("disable_ssl", Some("Email")) => "Allow plaintext SMTP".into(),
                        ("client_id2", Some("Email")) => "From address".into(),
                        ("client_secret2", Some("Email")) => "From name".into(),
                        ("region_id", Some("SMS")) => "SMS region".into(),
                        ("method", Some("Email" | "SMS" | "Notification")) => {
                            "HTTP request method".into()
                        }
                        ("user_mapping", Some("Email" | "SMS")) => {
                            "HTTP body mapping (JSON)".into()
                        }
                        ("issuer_url", Some("Email" | "SMS")) => "HTTP content type".into(),
                        ("title", Some("Notification")) if custom_delivery(editor) => {
                            "Notification parameter name".into()
                        }
                        ("domain", Some("OAuth")) if read(editor, "type") == "OIDC" => {
                            "OIDC issuer base".into()
                        }
                        ("domain", Some("OAuth")) if read(editor, "type") == "Okta" => {
                            "Okta issuer base".into()
                        }
                        ("content", Some("OAuth")) if read(editor, "type") == "WeChat" => {
                            "WeChat private key / content".into()
                        }
                        _ => name.to_string(),
                    }
                } else {
                    name.to_string()
                }
            });
            let control: Element = match field.kind {
                FieldKind::Toggle => boxed(
                    sapid::checkbox()
                        .label(accessible)
                        .checked(scope.bond(move || read(editor, key).as_bool().unwrap_or(false)))
                        .on_checked_change(move |v| update(editor, key, json!(v), message)),
                ),
                FieldKind::Select(options) => {
                    // Semantic option keys are ASCII tokens. API values can
                    // contain spaces or other characters, so retain them separately.
                    let values: Vec<String> =
                        options.iter().map(|option| option.value.clone()).collect();
                    let selected_values = values.clone();
                    boxed(
                        sapid::native_select(key)
                            .name(accessible)
                            .value(scope.bond(move || {
                                let current = read(editor, key);
                                selected_values
                                    .iter()
                                    .position(|value| current.as_str() == Some(value.as_str()))
                                    .map(|index| index.to_string())
                            }))
                            .options(options.into_iter().enumerate().map(|(index, option)| {
                                sapid::select_option(index.to_string(), option.label)
                            }))
                            .on_value_change(move |selected| {
                                let value = selected
                                    .and_then(|key| key.parse::<usize>().ok())
                                    .and_then(|index| values.get(index))
                                    .cloned()
                                    .unwrap_or_default();
                                if config.slug == "syncers"
                                    && key == "type"
                                    && matches!(value.as_str(), "Azure AD" | "Google Workspace")
                                    && read(editor, "type") != value
                                {
                                    if let Value::Object(mut data) = editor.get().value {
                                        data.insert("type".into(), json!(value));
                                        data.insert("is_read_only".into(), json!(true));
                                        data.insert("table_columns".into(), json!([]));
                                        for key in [
                                            "database_type",
                                            "ssl_mode",
                                            "table",
                                            "affiliation_table",
                                        ] {
                                            data.insert(key.into(), Value::Null);
                                        }
                                        for key in ["host", "user", "password", "database"] {
                                            data.insert(key.into(), json!(""));
                                        }
                                        data.insert("port".into(), json!(443));
                                        reset(editor, Value::Object(data));
                                        message.set(String::new());
                                        return;
                                    }
                                }
                                if config.slug == "syncers"
                                    && key == "type"
                                    && value == "SCIM"
                                    && read(editor, "type") != "SCIM"
                                {
                                    if let Value::Object(mut data) = editor.get().value {
                                        data.insert("type".into(), json!("SCIM"));
                                        data.insert("is_read_only".into(), json!(true));
                                        data.insert("table_columns".into(), json!([]));
                                        for field in [
                                            "database_type",
                                            "ssl_mode",
                                            "database",
                                            "table",
                                            "affiliation_table",
                                        ] {
                                            data.insert(field.into(), Value::Null);
                                        }
                                        for field in ["host", "user", "password"] {
                                            data.insert(field.into(), json!(""));
                                        }
                                        reset(editor, Value::Object(data));
                                        message.set(String::new());
                                        return;
                                    }
                                }
                                if config.slug == "syncers"
                                    && key == "type"
                                    && matches!(value.as_str(), "LDAP" | "Active Directory")
                                    && read(editor, "type").as_str() != Some(value.as_str())
                                {
                                    if let Value::Object(mut data) = editor.get().value {
                                        data.insert("type".into(), json!(value));
                                        data.insert("is_read_only".into(), json!(true));
                                        data.insert("table_columns".into(), json!([]));
                                        data.insert("database_type".into(), Value::Null);
                                        data.insert("affiliation_table".into(), Value::Null);
                                        data.insert("database".into(), json!(""));
                                        data.insert("table".into(), json!(""));
                                        data.insert("port".into(), json!(389));
                                        data.insert("ssl_mode".into(), json!("disable"));
                                        reset(editor, Value::Object(data));
                                        message.set(String::new());
                                        return;
                                    }
                                }
                                update(editor, key, json!(value), message);
                            }),
                    )
                }
                kind => {
                    let draft = scope.cage(String::new());
                    let is_json = matches!(kind, FieldKind::Json);
                    let is_number = matches!(kind, FieldKind::Number);
                    let is_tags = matches!(kind, FieldKind::Tags);
                    scope.effect(move || {
                        if let Some((text, _)) = editor.get().invalid.get(key) {
                            draft.set(text.clone());
                            return;
                        }
                        let value = read(editor, key);
                        draft.set(if is_json {
                            if config.slug == "providers"
                                && matches!(key, "metadata" | "user_mapping" | "http_headers")
                            {
                                value.as_str().map(str::to_owned).unwrap_or_else(|| {
                                    if value.is_null() {
                                        "{}".into()
                                    } else {
                                        crate::api::pretty_json(&value)
                                    }
                                })
                            } else {
                                crate::api::pretty_json(&value)
                            }
                        } else if is_tags {
                            value
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .unwrap_or_default()
                        } else {
                            value.as_str().map(str::to_string).unwrap_or_else(|| {
                                if value.is_null() {
                                    String::new()
                                } else {
                                    value.to_string()
                                }
                            })
                        });
                    });
                    let change = move |next: String| {
                        draft.set(next.clone());
                        let parsed = if is_json {
                            serde_json::from_str::<Value>(&next)
                                .map(|v| {
                                    if config.slug == "providers" && key == "metadata" {
                                        json!(v.to_string())
                                    } else {
                                        v
                                    }
                                })
                                .map_err(|e| e.to_string())
                        } else if is_number {
                            next.parse::<serde_json::Number>()
                                .map(Value::Number)
                                .map_err(|_| "Enter a finite number".to_string())
                        } else if is_tags {
                            Ok(json!(
                                next.split(',')
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .collect::<Vec<_>>()
                            ))
                        } else {
                            Ok(json!(next))
                        };
                        match parsed {
                            Ok(value) => update(editor, key, value, message),
                            Err(error) => {
                                let error = format!("{name}: {error}");
                                let mut state = editor.get();
                                state.field(key, Err((next, error.clone())));
                                editor.set(state);
                                message.set(error);
                            }
                        }
                    };
                    if matches!(kind, FieldKind::ProviderContent) {
                        boxed(stack((
                            when(
                                scope.bond(move || read(editor, "type") == "WeChat"),
                                move || {
                                    widget(move |scope| {
                                        sapid::password_input()
                                            .name("WeChat private key / content")
                                            .value(draft)
                                            .on_value_change(change)
                                            .build(scope)
                                    })
                                },
                            ),
                            when(
                                scope.bond(move || read(editor, "type") != "WeChat"),
                                move || {
                                    widget(move |scope| {
                                        sapid::textarea()
                                            .name("Content / discovery ports")
                                            .value(draft)
                                            .on_value_change(change)
                                            .rows(5)
                                            .build(scope)
                                    })
                                },
                            ),
                        )))
                    } else if matches!(kind, FieldKind::Json | FieldKind::TextArea) {
                        boxed(
                            sapid::textarea()
                                .name(accessible)
                                .value(draft)
                                .on_value_change(change)
                                .rows(5),
                        )
                    } else if matches!(kind, FieldKind::SecondaryCredential) {
                        boxed(stack((
                            when(
                                scope.bond(move || read(editor, "category") == "Email"),
                                move || {
                                    widget(move |scope| {
                                        sapid::text_field()
                                            .name("From name")
                                            .value(draft)
                                            .on_value_change(change)
                                            .build(scope)
                                    })
                                },
                            ),
                            when(
                                scope.bond(move || read(editor, "category") != "Email"),
                                move || {
                                    widget(move |scope| {
                                        sapid::password_input()
                                            .name("Secondary client secret")
                                            .value(draft)
                                            .on_value_change(change)
                                            .build(scope)
                                    })
                                },
                            ),
                        )))
                    } else if matches!(kind, FieldKind::Password) {
                        boxed(
                            sapid::password_input()
                                .name(accessible)
                                .value(draft)
                                .on_value_change(change),
                        )
                    } else {
                        boxed(
                            sapid::text_field()
                                .name(accessible)
                                .value(draft)
                                .required(field.required)
                                .on_value_change(change),
                        )
                    }
                }
            };
            let title = scope.bond(move || {
                if config.slug == "syncers" && cloud_directory(editor) {
                    cloud_label(editor, key).unwrap_or(name)
                } else if config.slug == "syncers"
                    && matches!(
                        read(editor, "type").as_str(),
                        Some("LDAP" | "Active Directory")
                    )
                {
                    match key {
                        "database" => "Base DN",
                        "table" => "LDAP search filter (blank uses directory default)",
                        "user" => "Bind DN",
                        "password" => "Bind password",
                        _ => name,
                    }
                } else if config.slug == "providers" {
                    match (key, read(editor, "category").as_str()) {
                        ("disable_ssl", Some("Email")) => "Allow plaintext SMTP",
                        ("client_id2", Some("Email")) => "From address",
                        ("client_secret2", Some("Email")) => "From name",
                        ("region_id", Some("SMS")) => "SMS region",
                        ("method", Some("Email" | "SMS" | "Notification")) => "HTTP request method",
                        ("user_mapping", Some("Email" | "SMS")) => "HTTP body mapping (JSON)",
                        ("issuer_url", Some("Email" | "SMS")) => "HTTP content type",
                        ("title", Some("Notification")) if custom_delivery(editor) => {
                            "Notification parameter name"
                        }
                        ("domain", Some("OAuth")) if read(editor, "type") == "OIDC" => {
                            "OIDC issuer base"
                        }
                        ("domain", Some("OAuth")) if read(editor, "type") == "Okta" => {
                            "Okta issuer base"
                        }
                        _ => name,
                    }
                } else {
                    name
                }
            });
            widgets.push(boxed(
                stack((text().content_fn(move || title.get().to_string()), control)).class_fn(
                    move || {
                        let directory = matches!(
                            read(editor, "type").as_str(),
                            Some("LDAP" | "Active Directory")
                        );
                        let hidden = (config.slug == "providers"
                            && !provider_field_visible(editor, key))
                            || config.slug == "syncers"
                                && ((read(editor, "type") == "SCIM"
                                    && [
                                        "database_type",
                                        "ssl_mode",
                                        "port",
                                        "database",
                                        "table",
                                        "affiliation_table",
                                    ]
                                    .contains(&key))
                                    || (cloud_directory(editor)
                                        && [
                                            "database_type",
                                            "ssl_mode",
                                            "port",
                                            "table",
                                            "affiliation_table",
                                        ]
                                        .contains(&key))
                                    || (directory
                                        && ["database_type", "affiliation_table", "ssl_mode"]
                                            .contains(&key)));
                        if hidden {
                            "stack hidden".into()
                        } else {
                            "stack".into()
                        }
                    },
                ),
            ));
        }
        let structured = stack(widgets);
        stack((
            stack((
            stack((
            when(scope.bond(move || config.slug=="syncers" && read(editor,"type")=="SCIM"), || label("SCIM reads users from Host/Users. Enter an HTTPS base URL, or local HTTP for testing. Leave Username blank and put a Bearer token in Password; enter both for Basic authentication. Empty mappings use standard SCIM fields. Only read-only synchronization is supported.")),
            when(scope.bond(move || config.slug=="syncers" && read(editor,"type")=="Azure AD"),||label("Azure AD uses your tenant ID or domain, application client ID and client secret to read Microsoft Graph. Grant the application directory read permissions. Synchronization is read-only and preserves local passwords, MFA and account links. Empty mappings use the standard directory fields. Cloud transport options may override token_endpoint and api_base; internal endpoints require global administrator review and approval.")),
            when(scope.bond(move || config.slug=="syncers" && read(editor,"type")=="Google Workspace"),||label("Google Workspace requires a service account JSON key with domain-wide delegation and a delegated administrator email. Service account email may be empty or must match client_email in the key. Users, groups and memberships are fully read before local changes apply. Managed groups preserve manual memberships; remote administrators do not become local administrators. Cloud transport options may set api_base and customer. Internal endpoints, including a private token_uri in the key, require separate global approval.")),
            when(scope.bond(move || config.slug=="syncers" && matches!(read(editor,"type").as_str(),Some("LDAP"|"Active Directory"))),||label("Directory synchronization is read-only. Host accepts ldap:// or ldaps://; use Base DN and an optional LDAP filter, not SQL database/table names. Empty mappings use directory defaults. Active Directory tracks objectGUID across DN/OU/name changes and reads the account-disabled bit. Use starttls with ldap:// or ldaps:// for encrypted connections.")),
            )),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="Storage"),||label("Storage: Bucket is the container/bucket; Region is used by S3/MinIO. Domain takes precedence over Endpoint as the public/CDN base for Azure Blob and Google Cloud Storage. For Azure Blob and Google Cloud Storage, Domain's path and Path prefix become part of the stored object key. MinIO/S3 Endpoint is the storage API origin. Without a public base, resource access uses a fresh signed URL or authenticated download. Azure Client ID is the account name and Client secret is its base64 account key. Google Cloud Storage Client secret is the full service_account JSON, including private_key and token_uri; keep it out of Content. Metadata may contain the advanced storageApiEndpoint API-origin override; this is separate from the public/CDN base.")),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="OAuth"),||label("Custom OAuth uses the authorization, token and user info URLs. Scopes are sent during sign-in and account linking. User mapping maps id, username, displayName, email, emailVerified, phone, phoneVerified or avatarUrl to dot-separated response paths, for example {\"id\":\"data.employeeId\",\"displayName\":\"data.name\"}. Changing identity configuration requires starting a new sign-in.")),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="OAuth" && read(editor,"type")=="Okta"),||label("Okta issuer base is the complete authorization-server URL, including any path such as https://example.okta.com/oauth2/default. The provider appends /v1/authorize, /v1/token and /v1/userinfo. Issuer URL is a fallback when the issuer base is empty.")),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="OAuth" && read(editor,"type")=="WeChat"),||label("WeChat website login uses Client ID and Client secret. In the WeChat browser, Secondary client ID and Secondary client secret are the official-account credentials. Configure both before mobile sign-in. The selected account remains bound to that login attempt across callback and MFA. A changed credential requires starting sign-in again; accounts are never linked by display name or email.")),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="Email"),||label("From address uses the secondary client ID; From name uses the secondary client secret field as a public display name. SMTP Host and Port select the mail server. Legacy secure defaults use implicit TLS on port 465 and require STARTTLS elsewhere; the legacy plaintext toggle permits a relay without STARTTLS. Explicit Enable requires implicit TLS on any port. Auto chooses implicit TLS on 465 and optional STARTTLS elsewhere; Disable uses optional STARTTLS on all ports. Auto and Disable allow plaintext when the relay has no STARTTLS. TLS certificate verification remains enabled.")),
            when(scope.bond(move || config.slug=="providers" && custom_delivery(editor)),||label("Custom HTTP: leave Method empty to retain the existing JSON protocol. An explicit method enables the Casdoor protocol. Email supports GET/POST/PUT/DELETE; HTTP content type is application/json or application/x-www-form-urlencoded (default). Body mapping renames request fields. Notification supports GET/POST and uses Notification parameter name for the content field, plus recipient. HTTP headers are sent to the configured endpoint and remain masked. Internal endpoints require separate global administrator approval; configuration changes require approval again.")),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="OAuth" && read(editor,"type")=="OIDC"),||label("OIDC issuer base takes precedence over Issuer URL. The server discovers authorization, token and user info endpoints from the issuer metadata; explicit URLs override discovered endpoints. The discovered issuer must match. Providers publishing JWKS can return a signed ID token without UserInfo; signatures, audience and a login-bound nonce are verified. When UserInfo is also returned, its subject must match. Authentication method accepts client_secret_basic, client_secret_post, private_key_jwt or none; leave it empty to use discovery. For private_key_jwt, Client secret is a JSON object with private_key (PEM), algorithm and optional kid. Store only the public key at your identity provider; the private key stays masked here. Signed identities support RS256/384/512, PS256/384/512, ES256 and ES384. An unverified token is never accepted as identity.")),
            when(scope.bond(move || config.slug=="providers" && read(editor,"category")=="SMS"),||label("Twilio uses the client ID as account SID and client secret as auth token. Sender uses application ID, then signature, then default receiver. HTTP SMS uses Endpoint and the client secret API key.")),
            when(scope.bond(move || config.slug=="providers"),||label("Saved secrets are masked. Leave a secret blank to retain it; enter a new value to rotate it. Use the explicit clear controls to remove saved credentials. Metadata shows only safe or masked configuration; JSON objects merge by key and {} retains existing keys. Webhook URLs are masked; *** preserves the saved URL. Enter a replacement explicitly to change it. Do not place credentials in public text fields.")),
            when(scope.bond(move || config.slug=="organizations"),||label("Kerberos uses your browser's integrated authentication. Configure the realm, KDC host and HTTP service plus a base64 MIT keytab. The masked *** value preserves the saved keytab. Clear all four fields together to disable it.")),
            )),
            when(scope.bond(move || config.slug=="syncers" && matches!(read(editor,"type").as_str(),Some("LDAP"|"Active Directory"))),move ||widget(move |scope| {
                sapid::checkbox().label("Use StartTLS with ldap://").checked(scope.bond(move ||read(editor,"ssl_mode")=="starttls")).on_checked_change(move |checked|update(editor,"ssl_mode",json!(if checked{"starttls"}else{"disable"}),message)).build(scope)
            })),
            sapid::button()
                .label("Switch structured / JSON editor")
                .on_press(move || {
                    let mut state=editor.get();
                    match state.payload(){
                        Err(error)=>message.set(error),
                        Ok(value)=>{
                            if raw.get(){state.replace(value);}else{state.raw=Some(crate::api::pretty_json(&value));state.revision+=1;}
                            editor.set(state);
                            message.set(String::new());
                        }
                    }
                }),
            // Both editors keep their identities, including selection and draft state.
            glory::ui::view()
                .class_fn(move || {
                    if raw.get() {
                        "hidden"
                    } else {
                        "structured-editor"
                    }
                    .into()
                })
                .fill(structured),
            glory::ui::view()
                .class_fn(move || if raw.get() { "json-editor" } else { "hidden" }.into())
                .fill(
                    sapid::textarea()
                        .name("Resource JSON")
                        .value(scope.bond(move ||editor.get().raw.unwrap_or_default()))
                        .on_value_change(move |value| {
                            let mut state=editor.get();
                            if state.raw.is_some(){state.raw=Some(value);state.revision+=1;editor.set(state);}
                        })
                        .rows(18),
                ),
        ))
        .build(scope)
    }))
}
mod providers;
mod syncers;
fn select(values: &[(&str, &str)]) -> FieldKind {
    FieldKind::Select(
        values
            .iter()
            .map(|(value, label)| SelectOption {
                value: (*value).into(),
                label: (*label).into(),
            })
            .collect(),
    )
}
fn field(key: &'static str, label: &'static str, kind: FieldKind, required: bool) -> FieldDef {
    FieldDef {
        key,
        label,
        kind,
        required,
    }
}
include!(concat!(env!("OUT_DIR"), "/request_fields.rs"));
fn fields_for_resource(slug: &str) -> Vec<FieldDef> {
    match slug {
        "providers" => providers::fields(),
        "syncers" => syncers::fields(),
        "records" => vec![
            field("owner", "Owner", FieldKind::Text, false),
            field("name", "Name", FieldKind::Text, false),
            field("organization", "Organization", FieldKind::Text, false),
            field("client_ip", "Client IP", FieldKind::Text, false),
            field("user", "User", FieldKind::Text, false),
            field("method", "Method", FieldKind::Text, false),
            field("request_uri", "Request URI", FieldKind::Text, false),
            field("action", "Action", FieldKind::Text, false),
            field("is_triggered", "Triggered", FieldKind::Toggle, false),
        ],
        "orders" => vec![
            field("owner", "Owner", FieldKind::Text, true),
            field("name", "Name", FieldKind::Text, true),
            field("display_name", "Display name", FieldKind::Text, false),
            field("product_name", "Product", FieldKind::Text, true),
            field("user", "User", FieldKind::Text, true),
            field("quantity", "Quantity", FieldKind::Number, false),
            field("price", "Price", FieldKind::Number, false),
            field("currency", "Currency", FieldKind::Text, false),
            field(
                "status",
                "Status",
                select(&[
                    ("Created", "Created"),
                    ("Paid", "Paid"),
                    ("Cancelled", "Cancelled"),
                ]),
                false,
            ),
        ],
        "payments" => vec![
            field("owner", "Owner", FieldKind::Text, true),
            field("name", "Name", FieldKind::Text, true),
            field("display_name", "Display name", FieldKind::Text, false),
            field("organization", "Organization", FieldKind::Text, true),
            field("provider", "Provider", FieldKind::Text, true),
            field(
                "type",
                "Type",
                select(&[
                    ("PayPal", "PayPal"),
                    ("Stripe", "Stripe"),
                    ("Alipay", "Alipay"),
                    ("WeChat Pay", "WeChat Pay"),
                ]),
                false,
            ),
            field("amount", "Amount", FieldKind::Number, false),
            field("currency", "Currency", FieldKind::Text, false),
            field("return_url", "Return URL", FieldKind::Text, false),
            field(
                "status",
                "Status",
                select(&[
                    ("Created", "Created"),
                    ("Paid", "Paid"),
                    ("Failed", "Failed"),
                ]),
                false,
            ),
        ],
        _ => request_fields(slug)
            .into_iter()
            .map(|mut f| {
                f.label = match (slug, f.key) {
                    ("organizations", "website_url") => "Website URL",
                    ("organizations", "favicon") => "Favicon URL",
                    ("organizations", "record_retention_days") => {
                        "Audit retention days (0 inherits site policy)"
                    }
                    ("organizations", "is_enabled") => "Enabled",
                    ("organizations", "kerberos_kdc_host") => "Kerberos KDC host",
                    ("organizations", "kerberos_service_name") => "Kerberos HTTP service",
                    ("organizations", "kerberos_keytab") => "Kerberos keytab (base64)",
                    ("applications", "logo") => "Logo URL",
                    ("applications", "homepage_url") => "Homepage URL",
                    ("applications", "client_id") => "Client ID",
                    ("applications", "redirect_uris") => "Redirect URIs",
                    ("applications", "expire_in_hours") => "Token expiry (hours)",
                    ("applications", "enable_password") => "Enable password login",
                    ("applications", "enable_sign_up") => "Enable sign-up",
                    ("applications", "enable_code_signin") => "Enable code sign-in",
                    ("applications", "providers") => "Providers (JSON)",
                    ("users", "name") => "Username",
                    ("users", "avatar") => "Avatar URL",
                    ("users", "properties") => "Properties (JSON)",
                    ("groups", "parent_id") => "Parent group ID",
                    ("groups", "is_enabled") => "Enabled",
                    ("invitations", "code") => "Invitation code",
                    ("invitations", "is_enabled") => "Enabled",
                    ("roles", "roles") => "Sub-roles",
                    ("roles", "is_enabled") => "Enabled",
                    ("permissions", "is_enabled") => "Enabled",
                    ("tokens", "expires_in") => "Expires in (seconds)",
                    ("sessions", "user_id") => "User ID",
                    ("sessions", "session_id") => "Session ID",
                    ("models", "model_text") => "Model text (Casbin)",
                    ("models", "is_enabled") => "Enabled",
                    ("adapters", "database") => "Database name",
                    ("enforcers", "is_enabled") => "Enabled",
                    ("rules", "expressions") => "Expressions (JSON)",
                    ("rules", "is_verbose") => "Verbose",
                    ("sites", "ssl_mode") => "SSL mode",
                    ("sites", "host") => "Backend host",
                    ("sites", "rules") => "Rules (JSON)",
                    ("sites", "is_enabled") => "Enabled",
                    ("certs", "crypto_algorithm") => "Algorithm",
                    ("certs", "expire_in_years") => "Expiry (years)",
                    ("certs", "certificate") => "Certificate (PEM)",
                    ("certs", "private_key") => "Private key (PEM)",
                    ("resources", "user_id") => "User ID",
                    ("resources", "file_size") => "File size (bytes)",
                    ("resources", "url") => "URL",
                    ("webhooks", "url") => "URL",
                    ("webhooks", "headers") => "Headers (JSON)",
                    ("webhooks", "is_enabled") => "Enabled",
                    ("forms", "form_items") => "Form items (JSON)",
                    ("products", "image") => "Image URL",
                    ("products", "detail") => "Product detail",
                    ("products", "quantity") => "Quantity (-1 for unlimited)",
                    ("products", "is_recharge") => "Recharge product",
                    ("products", "recharge_options") => "Recharge amounts (JSON array)",
                    ("products", "disable_custom_recharge") => "Only preset recharge amounts",
                    ("products", "plan_id") => "Bound plan ID or owner/name",
                    ("plans", "price_per_month") => "Monthly price",
                    ("plans", "price_per_year") => "Yearly price",
                    ("plans", "role") => "Granted role ID or owner/name",
                    ("plans", "options") => "Plan options",
                    ("plans", "is_enabled") => "Enabled",
                    ("pricings", "plans") => "Plan references (JSON array)",
                    ("pricings", "is_invite_only") => "Invite-only pricing",
                    ("pricings", "users") => "Invited usernames (empty allows the whole tenant)",
                    ("pricings", "trial_duration") => "Trial duration (days)",
                    ("pricings", "is_enabled") => "Enabled",
                    ("transactions", "product_name") => "Product",
                    _ => f.label,
                };
                f.kind = match (slug, f.key) {
                    ("organizations", "password_type") => select(&[
                        ("plain", "Plain"),
                        ("salt", "Salt"),
                        ("md5-salt", "MD5-Salt"),
                        ("bcrypt", "Bcrypt"),
                        ("argon2id", "Argon2id"),
                    ]),
                    ("organizations", "languages") => FieldKind::Tags,
                    ("organizations", "tags") => FieldKind::Tags,
                    ("organizations", "kerberos_keytab") => FieldKind::Password,
                    ("applications", "description") => FieldKind::TextArea,
                    ("applications", "client_secret") => FieldKind::Password,
                    ("applications", "redirect_uris") => FieldKind::Tags,
                    ("applications", "grant_types") => FieldKind::Tags,
                    ("applications", "token_format") => {
                        select(&[("JWT", "JWT"), ("JWT-Empty", "JWT (empty)")])
                    }
                    ("applications", "providers") => FieldKind::Json,
                    ("users", "password") => FieldKind::Password,
                    ("users", "bio") => FieldKind::TextArea,
                    ("users", "type") => {
                        select(&[("normal-user", "Normal user"), ("admin", "Admin")])
                    }
                    ("users", "tags") => FieldKind::Tags,
                    ("users", "properties") => FieldKind::Json,
                    ("groups", "type") => {
                        select(&[("virtual", "Virtual"), ("physical", "Physical")])
                    }
                    ("groups", "users") => FieldKind::Tags,
                    ("roles", "description") => FieldKind::TextArea,
                    ("roles", "users") => FieldKind::Tags,
                    ("roles", "roles") => FieldKind::Tags,
                    ("permissions", "description") => FieldKind::TextArea,
                    ("permissions", "resource_type") => {
                        select(&[("API", "API"), ("UI", "UI"), ("Menu", "Menu")])
                    }
                    ("permissions", "resources") => FieldKind::Tags,
                    ("permissions", "actions") => FieldKind::Tags,
                    ("permissions", "users") => FieldKind::Tags,
                    ("permissions", "roles") => FieldKind::Tags,
                    ("permissions", "effect") => select(&[("Allow", "Allow"), ("Deny", "Deny")]),
                    ("tokens", "token_type") => select(&[
                        ("access-token", "Access token"),
                        ("refresh-token", "Refresh token"),
                        ("authorization-code", "Authorization code"),
                    ]),
                    ("tokens", "access_token") => FieldKind::TextArea,
                    ("models", "model_text") => FieldKind::TextArea,
                    ("models", "description") => FieldKind::TextArea,
                    ("adapters", "adapter_type") => {
                        select(&[("Database", "Database"), ("File", "File"), ("HTTP", "HTTP")])
                    }
                    ("adapters", "password") => FieldKind::Password,
                    ("adapters", "database_type") => select(&[
                        ("postgres", "PostgreSQL"),
                        ("mysql", "MySQL"),
                        ("sqlite", "SQLite"),
                    ]),
                    ("enforcers", "description") => FieldKind::TextArea,
                    ("rules", "rule_type") => select(&[
                        ("User-Agent", "User-Agent"),
                        ("IP", "IP"),
                        ("WAF", "WAF"),
                        ("Compound", "Compound"),
                    ]),
                    ("rules", "expressions") => FieldKind::Json,
                    ("rules", "action") => select(&[
                        ("Allow", "Allow"),
                        ("Block", "Block"),
                        ("Redirect", "Redirect"),
                        ("Log", "Log"),
                    ]),
                    ("sites", "ssl_mode") => select(&[
                        ("HTTPS Only", "HTTPS Only"),
                        ("HTTP Only", "HTTP Only"),
                        ("Both", "Both"),
                    ]),
                    ("sites", "description") => FieldKind::TextArea,
                    ("sites", "rules") => FieldKind::Json,
                    ("certs", "scope") => select(&[("JWT", "JWT"), ("SAML", "SAML")]),
                    ("certs", "type") => select(&[("x509", "X.509")]),
                    ("certs", "crypto_algorithm") => select(&[
                        ("RS256", "RS256"),
                        ("RS384", "RS384"),
                        ("RS512", "RS512"),
                        ("ES256", "ES256"),
                        ("ES384", "ES384"),
                        ("ES512", "ES512"),
                    ]),
                    ("certs", "certificate") => FieldKind::TextArea,
                    ("certs", "private_key") => FieldKind::TextArea,
                    ("resources", "description") => FieldKind::TextArea,
                    ("webhooks", "content_type") => select(&[
                        ("application/json", "JSON"),
                        ("application/x-www-form-urlencoded", "Form"),
                    ]),
                    ("webhooks", "events") => FieldKind::Tags,
                    ("webhooks", "headers") => FieldKind::Json,
                    ("forms", "form_items") => FieldKind::Json,
                    ("tickets", "body") => FieldKind::TextArea,
                    ("tickets", "status") => select(&[
                        ("Open", "Open"),
                        ("In Progress", "In Progress"),
                        ("Closed", "Closed"),
                    ]),
                    ("products", "description") => FieldKind::TextArea,
                    ("products", "detail") => FieldKind::TextArea,
                    ("products", "recharge_options") => FieldKind::Json,
                    ("plans", "description") => FieldKind::TextArea,
                    ("plans", "options") => FieldKind::TextArea,
                    ("pricings", "description") => FieldKind::TextArea,
                    ("pricings", "plans") => FieldKind::TextArea,
                    ("pricings", "users") => FieldKind::Tags,
                    ("subscriptions", "status") => select(&[
                        ("Active", "Active"),
                        ("Cancelled", "Cancelled"),
                        ("Expired", "Expired"),
                        ("Pending", "Pending"),
                    ]),
                    ("transactions", "detail") => FieldKind::TextArea,
                    _ => f.kind,
                };
                f
            })
            .collect(),
    }
}
#[cfg(test)]
mod draft_tests {
    use super::*;
    #[test]
    fn invalid_inputs_survive_unrelated_edits() {
        let mut state = Draft::new(json!({"port":443}));
        state.field("port", Err(("x".into(), "number".into())));
        state.field("options", Err(("{".into(), "JSON".into())));
        state.field("name", Ok(json!("A")));
        assert!(state.payload().is_err());
        state.field("port", Ok(json!(80)));
        assert!(state.payload().is_err());
        state.field("options", Ok(json!({})));
        assert_eq!(
            state.payload().unwrap(),
            json!({"port":80,"options":{},"name":"A"})
        );
        state.raw = Some("{".into());
        assert!(state.payload().is_err());
        let pending = state.revision;
        state.replace(json!({"id":"B"}));
        assert_ne!(pending, state.revision);
        assert_eq!(state.payload().unwrap(), json!({"id":"B"}));
    }
}

pub fn retain_writable(
    slug: &str,
    create: bool,
    value: &mut Value,
) -> std::result::Result<(), String> {
    let fields = writable(slug, create);
    if fields.is_empty() {
        return Err("This resource has no editable request model".into());
    }
    let object = value.as_object_mut().ok_or("Expected a resource object")?;
    object.retain(|key, _| fields.contains(&key.as_str()));
    Ok(())
}
#[test]
fn resource_contracts() {
    let mut errors = Vec::new();
    for config in crate::resources::RESOURCES {
        if matches!(config.slug, "orders" | "payments" | "records") {
            continue;
        }
        let template: Value = serde_json::from_str(config.template).unwrap();
        let allowed = writable(config.slug, true);
        for key in template.as_object().unwrap().keys() {
            if !allowed.contains(&key.as_str()) {
                errors.push(format!("{}.{} unknown", config.slug, key));
            }
        }
        for f in request_fields(config.slug) {
            if f.required && template[f.key].is_null() {
                errors.push(format!("{}.{} missing", config.slug, f.key));
            }
        }
    }
    assert!(errors.is_empty(), "{errors:?}");
}
