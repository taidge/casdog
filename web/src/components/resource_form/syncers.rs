use super::*;
pub(super) fn fields() -> Vec<FieldDef> {
    vec![
        field("owner", "Owner", FieldKind::Text, true),
        field("name", "Name", FieldKind::Text, true),
        field("organization", "Organization", FieldKind::Text, true),
        field(
            "type",
            "Type",
            select(&[
                ("Database", "Database"),
                ("Active Directory", "Active Directory"),
                ("LDAP", "LDAP"),
                ("Keycloak", "Keycloak"),
                ("SCIM", "SCIM"),
                ("Azure AD", "Azure AD"),
                ("Google Workspace", "Google Workspace"),
            ]),
            true,
        ),
        field(
            "database_type",
            "Database type",
            FieldKind::Select(vec![
                SelectOption {
                    value: "postgres".into(),
                    label: "PostgreSQL".into(),
                },
                SelectOption {
                    value: "mysql".into(),
                    label: "MySQL".into(),
                },
                SelectOption {
                    value: "mariadb".into(),
                    label: "MariaDB".into(),
                },
            ]),
            false,
        ),
        field(
            "ssl_mode",
            "SSL mode",
            select(&[
                ("starttls", "StartTLS (LDAP)"),
                ("disable", "Disable"),
                ("require", "Require"),
                ("verify-full", "Verify full"),
            ]),
            false,
        ),
        field("host", "Host", FieldKind::Text, false),
        field("port", "Port", FieldKind::Number, false),
        field("user", "Username", FieldKind::Text, false),
        field("password", "Password", FieldKind::Password, false),
        field("database", "Database", FieldKind::Text, false),
        field("table", "Table", FieldKind::Text, false),
        field(
            "table_columns",
            "Field mappings (JSON array)",
            FieldKind::Json,
            false,
        ),
        field(
            "is_read_only",
            "Read external source only",
            FieldKind::Toggle,
            false,
        ),
        field(
            "sync_interval",
            "Sync interval (minutes)",
            FieldKind::Number,
            false,
        ),
        field("is_enabled", "Enabled", FieldKind::Toggle, false),
    ]
}
