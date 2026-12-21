use super::*;
use diesel::migration::MigrationSource;
use std::collections::BTreeSet;

#[test]
fn dsql_versions_are_unique_and_never_mix_ddl_with_the_ledger() {
    let mut versions = BTreeSet::new();
    for m in MigrationSource::<Pg>::migrations(&MIGRATIONS).unwrap() {
        assert!(versions.insert(m.name().version().as_owned()), "duplicate version {}", m.name());
        assert!(!m.metadata().run_in_transaction(), "transactional migration {}", m.name());
    }
}

// Use the same migration runner and ledger. Only asynchronous DDL is specific to AWS.
fn postgres_ddl(conn: &mut PgConnection, sql: &str) -> Result<()> {
    assert!(sql.contains(" ASYNC "));
    conn.batch_execute(&sql.replacen(" ASYNC ", " ", 1))?;
    Ok(())
}

fn test_connection() -> PgConnection {
    let url = std::env::var("DSQL_MIGRATION_TEST_DATABASE_URL").expect("Missing test database URL");
    let mut conn = PgConnection::establish(&url).unwrap();
    conn.begin_test_transaction().unwrap();
    conn.batch_execute("SET LOCAL TIME ZONE 'Pacific/Honolulu'").unwrap();
    conn
}

fn schema(conn: &mut PgConnection, name: &str) {
    conn.batch_execute(&format!("CREATE SCHEMA {name}; SET LOCAL search_path TO {name}")).unwrap();
}

// Compare resulting schemas, including the squashed baseline and upstream migrations
// backdated before the last DSQL version. Treat validated IS NOT NULL checks as equivalent.
fn catalog(conn: &mut PgConnection) -> BTreeSet<String> {
    #[derive(QueryableByName)]
    struct Entry {
        #[diesel(sql_type = Text)]
        value: String,
    }
    sql_query(
        "SELECT concat_ws('|', c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
                a.attnotnull OR EXISTS (
                    SELECT FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'c'
                    AND k.convalidated AND a.attnum = ANY(k.conkey)
                    AND strpos(pg_get_constraintdef(k.oid), a.attname || ' IS NOT NULL') > 0
                ), pg_get_expr(d.adbin, d.adrelid)) AS value
         FROM pg_class c JOIN pg_attribute a ON c.oid = a.attrelid
         LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
         WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r'
             AND a.attnum > 0 AND NOT a.attisdropped
         UNION ALL
         SELECT conrelid::regclass::text || '|' || pg_get_constraintdef(oid)
         FROM pg_constraint WHERE connamespace = current_schema()::regnamespace AND contype <> 'c'
         UNION ALL
         SELECT replace(indexdef, current_schema() || '.', '') FROM pg_indexes
         WHERE schemaname = current_schema()",
    )
    .load::<Entry>(conn)
    .unwrap()
    .into_iter()
    .map(|entry| entry.value)
    .collect()
}

#[test]
#[ignore = "requires DSQL_MIGRATION_TEST_DATABASE_URL pointing to PostgreSQL"]
fn fresh_dsql_matches_all_postgresql_migrations() {
    let mut conn = test_connection();
    schema(&mut conn, "vw_upstream");
    conn.run_pending_migrations(super::super::postgresql_migrations::MIGRATIONS).unwrap();
    let expected = catalog(&mut conn);

    schema(&mut conn, "vw_dsql");
    migrate(&mut conn, postgres_ddl).unwrap();
    let actual = catalog(&mut conn);
    let differences = expected.symmetric_difference(&actual).collect::<Vec<_>>();
    assert!(differences.is_empty(), "Schema differences: {differences:#?}");
}

#[test]
#[ignore = "requires DSQL_MIGRATION_TEST_DATABASE_URL pointing to PostgreSQL"]
fn populated_upgrade_resumes_and_preserves_permissions_and_sends() {
    let mut conn = test_connection();
    schema(&mut conn, "vw_populated");
    for migration in conn.pending_migrations(MIGRATIONS).unwrap() {
        if migration.name().version() > "20261007120100".into() {
            break;
        }
        conn.run_migration(&DsqlMigration {
            migration,
            async_ddl: postgres_ddl,
        })
        .unwrap();
    }
    conn.batch_execute(include_str!("test_rows.sql")).unwrap();
    conn.batch_execute(include_str!("../../../aws/preflight-1.38.0.sql")).unwrap();

    // Lose the acknowledgement of a successful index job. A retry has
    // to verify the catalog entry before continuing to the constraints.
    let failure = migrate(&mut conn, |conn, sql| {
        postgres_ddl(conn, sql)?;
        Err("lost index acknowledgement".into())
    })
    .unwrap_err();
    assert!(failure.to_string().contains("lost index acknowledgement"), "{failure}");

    // Interrupt after adding a constraint. Diesel must not journal its version,
    // and a retry must finish validation without adding the same constraint twice.
    let failure = migrate(&mut conn, |conn, sql| {
        if sql.contains("VALIDATE CONSTRAINT archives_user_uuid_fkey") {
            return Err("simulated failed job".into());
        }
        postgres_ddl(conn, sql)
    })
    .unwrap_err();
    assert!(failure.to_string().contains("simulated failed job"), "{failure}");
    migrate(&mut conn, postgres_ddl).unwrap();
    assert!(!conn.has_pending_migration(MIGRATIONS).unwrap());
    conn.batch_execute(include_str!("../../../aws/verify-1.38.0.sql")).unwrap();
    conn.batch_execute(include_str!("assert_upgrade.sql")).unwrap();

    // Clients repopulate this after the one-time reset. It must survive every cold start.
    conn.batch_execute("UPDATE users SET key_id = 'fresh' WHERE uuid = 'u1'").unwrap();
    migrate(&mut conn, postgres_ddl).unwrap();
    assert!(
        sql_query("SELECT key_id = 'fresh' AS valid FROM users WHERE uuid = 'u1'")
            .get_result::<Status>(&mut conn)
            .unwrap()
            .valid
    );
}

#[test]
#[ignore = "requires DSQL_MIGRATION_TEST_DATABASE_URL pointing to PostgreSQL"]
fn upgrade_from_pre_1_37_5_ledger() {
    // The pre-upgrade snapshot had these seven versions and 212 application
    // columns. Recreate that starting point without importing any vault data.
    let mut conn = test_connection();
    schema(&mut conn, "vw_early");
    let versions = [
        "20241230100000",
        "20250109172300",
        "20250820120000",
        "20250820120100",
        "20250820120200",
        "20260309005927",
        "20260425120000",
    ];
    for migration in conn.pending_migrations(MIGRATIONS).unwrap() {
        if versions.contains(&migration.name().version().to_string().as_str()) {
            conn.run_migration(&DsqlMigration {
                migration,
                async_ddl: postgres_ddl,
            })
            .unwrap();
        }
    }
    assert_eq!(conn.applied_migrations().unwrap().len(), versions.len());
    conn.batch_execute(
        "INSERT INTO organizations (uuid, name, billing_email) VALUES ('org', 'org', 'org@example.invalid');
         INSERT INTO org_policies (uuid, org_uuid, atype, enabled, data) VALUES ('policy', 'org', 1, TRUE, '{}')",
    )
    .unwrap();
    migrate(&mut conn, postgres_ddl).unwrap();
    assert!(
        sql_query("SELECT revision_date = now() AT TIME ZONE 'utc' AS valid FROM org_policies")
            .get_result::<Status>(&mut conn)
            .unwrap()
            .valid
    );
    assert!(!conn.has_pending_migration(MIGRATIONS).unwrap());
}
