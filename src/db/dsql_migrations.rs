//! DSQL commits one DDL statement at a time. Keep Diesel's version ledger,
//! but only record a phase after all its statements and async jobs succeed.
use diesel::{
    Connection, OptionalExtension, PgConnection, QueryableByName, RunQueryDsl,
    connection::{BoxableConnection, SimpleConnection},
    migration::{Migration, MigrationMetadata, MigrationName, Result},
    pg::Pg,
    sql_query,
    sql_types::{Bool, Text},
};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness};

const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/dsql");
type AsyncDdl = fn(&mut PgConnection, &str) -> Result<()>;

pub fn run_migrations(db_url: &str) -> std::result::Result<(), super::Error> {
    let db_url = super::dsql::psql_url(db_url)?;
    let mut conn = PgConnection::establish(&db_url)?;
    migrate(&mut conn, run_job).map_err(std::io::Error::other)?;
    Ok(())
}

fn migrate(conn: &mut PgConnection, async_ddl: AsyncDdl) -> Result<()> {
    for migration in conn.pending_migrations(MIGRATIONS)? {
        let name = migration.name().to_string();
        info!("Applying DSQL migration {name}");
        conn.run_migration(&DsqlMigration {
            migration,
            async_ddl,
        })
        .map_err(|e| format!("DSQL migration {name} failed: {e}"))?;
    }
    Ok(())
}

fn run_job(conn: &mut PgConnection, sql: &str) -> Result<()> {
    #[derive(QueryableByName)]
    struct Job {
        #[diesel(sql_type = Text)]
        job_id: String,
    }
    #[derive(QueryableByName)]
    struct Outcome {
        #[diesel(sql_type = Bool)]
        succeeded: bool,
    }

    let job = sql_query(sql).get_result::<Job>(conn)?;
    info!("Waiting for DSQL job {}", job.job_id);
    let outcome = sql_query("CALL sys.wait_for_job($1)").bind::<Text, _>(&job.job_id).get_result::<Outcome>(conn)?;
    if !outcome.succeeded {
        return Err(format!("DSQL job {} failed, inspect sys.jobs", job.job_id).into());
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Status {
    #[diesel(sql_type = Bool)]
    valid: bool,
}

fn constraint(conn: &mut PgConnection, sql: &str, async_ddl: AsyncDdl) -> Result<()> {
    // The checked-in script has one named constraint per statement. A retry
    // can find a completed constraint or one whose validation failed.
    let mut words = sql.split_whitespace();
    let [Some("ALTER"), Some("TABLE"), Some(table), Some("ADD"), Some("CONSTRAINT"), Some(name)] =
        std::array::from_fn(|_| words.next())
    else {
        return Err("Expected an ALTER TABLE ADD CONSTRAINT statement".into());
    };
    let status = sql_query(
        "SELECT convalidated AS valid FROM pg_constraint
         WHERE conrelid = to_regclass($1) AND conname = $2",
    )
    .bind::<Text, _>(table)
    .bind::<Text, _>(name)
    .get_result::<Status>(conn)
    .optional()?;
    match status {
        Some(Status {
            valid: true,
        }) => return Ok(()),
        Some(_) => (),
        None => conn.batch_execute(sql)?,
    }
    async_ddl(conn, &format!("ALTER TABLE ASYNC {table} VALIDATE CONSTRAINT {name}"))
        .map_err(|e| format!("Validating {name}: {e}").into())
}

fn collection_index(conn: &mut PgConnection, sql: &str, async_ddl: AsyncDdl) -> Result<()> {
    let status = sql_query(
        "SELECT i.indisvalid AND i.indisunique AND i.indpred IS NULL AND i.indnkeyatts = 2
                AND i.indrelid = 'collections'::regclass
                AND a.attname = 'org_uuid' AND b.attname = 'default_user_uuid' AS valid
         FROM pg_index i
         LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
         LEFT JOIN pg_attribute b ON b.attrelid = i.indrelid AND b.attnum = i.indkey[1]
         WHERE i.indexrelid = to_regclass('collections_default_user_uuid')",
    )
    .get_result::<Status>(conn)
    .optional()?;
    match status {
        None => async_ddl(conn, sql),
        Some(Status {
            valid: true,
        }) => Ok(()),
        Some(_) => Err("Check collections_default_user_uuid and its DSQL job before retrying".into()),
    }
}

struct DsqlMigration {
    migration: Box<dyn Migration<Pg>>,
    async_ddl: AsyncDdl,
}

impl Migration<Pg> for DsqlMigration {
    fn run(&self, conn: &mut dyn BoxableConnection<Pg>) -> Result<()> {
        // Diesel embeds the SQL privately and sends each file as one batch.
        // Only these fixed scripts need per-statement handling. They contain
        // no semicolons in literals, comments or procedural bodies.
        macro_rules! scripts {
            ($($dir:literal => $kind:ident),+ $(,)?) => {
                match self.name().to_string().as_str() {
                    $($dir => (include_str!(concat!("../../migrations/dsql/", $dir, "/up.sql")), Step::$kind),)+
                    _ => return self.migration.run(conn),
                }
            };
        }
        enum Step {
            Bootstrap,
            Ddl,
            Backfill,
            Index,
            Constraint,
        }
        let (script, step) = scripts! {
            "2024-12-30-100000_create_tables" => Bootstrap,
            "2025-01-09-172300_add_manage" => Bootstrap,
            "2026-12-20-100000_add_release_columns" => Ddl,
            "2026-12-20-100100_set_release_defaults" => Ddl,
            "2026-12-20-100200_backfill_release_columns" => Backfill,
            "2026-12-20-100300_default_collection_index" => Index,
            "2026-12-20-100400_restore_constraints" => Constraint,
            "2026-12-20-100600_reset_user_key_id" => Backfill,
        };
        let conn = conn.downcast_mut::<PgConnection>().ok_or("DSQL requires a PostgreSQL connection")?;
        for sql in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            match step {
                Step::Bootstrap => {
                    // Preserve deployed files while making interrupted fresh installs resumable.
                    let sql = sql
                        .replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ")
                        .replace("ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ");
                    conn.batch_execute(&sql)?;
                }
                Step::Ddl => conn.batch_execute(sql)?,
                Step::Backfill => {
                    // Each batch removes its rows from the WHERE predicate.
                    while sql_query(sql).execute(conn)? > 0 {}
                }
                Step::Index => collection_index(conn, sql, self.async_ddl)?,
                Step::Constraint => constraint(conn, sql, self.async_ddl)?,
            }
        }
        Ok(())
    }

    fn revert(&self, conn: &mut dyn BoxableConnection<Pg>) -> Result<()> {
        self.migration.revert(conn)
    }

    fn metadata(&self) -> &dyn MigrationMetadata {
        self.migration.metadata()
    }

    fn name(&self) -> &dyn MigrationName {
        self.migration.name()
    }
}

#[cfg(test)]
mod tests;
