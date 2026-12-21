# Vaultwarden 1.38.0 on Aurora DSQL

Use this plan with the [serverless runbook](RELEASE_RUNBOOK.md). Schedule a
maintenance window. **Keep old and new writers apart.** This release drops
a column used by the old server, changes Send authorization and introduces
account and collection formats that make a binary downgrade unsafe.

## Release review

On 2026-12-21 the public installation reported Git revision `44acd469`
(the fork on 1.37.5) and web vault `2026.10.1`. Both servers advertise API
compatibility `2026.6.0`, so verify the Git revision separately.

- [Server 1.38.0](https://github.com/dani-garcia/vaultwarden/releases/tag/1.38.0)
  resolves to `d9c15a57f626348db121e48341e2a4c6b56b5547`. It fixes admin
  role changes and account recovery enrollment. Prioritize the update and
  rehearse both flows.
- Clients 2026.12.0 and later require this server. Upgrade clients to at
  least 2026.10.1 before creating or upgrading V2 accounts. New accounts use
  V2 by default. Check multi-organization recovery enrollment before adopting
  the new default `ENFORCE_SINGLE_ORG_WITH_RESET_PW_POLICY=true`. Keep
  experimental custom roles and trusted-device SSO off during cutover.
  Defer toggling existing organization ownership policies to provision My
  Items until after sign-off.
- [DockerSettings.yaml](../docker/DockerSettings.yaml) pins
  [bw_web_builds v2026.11.5](https://github.com/dani-garcia/bw_web_builds/releases/tag/v2026.11.5).
  The [build recipe](https://github.com/dani-garcia/bw_web_builds/blob/v2026.11.5/Dockerfile)
  uses [patched client commit 6f96561e](https://github.com/vaultwarden/vw_web_builds/commit/6f96561e1b7b5a04f1911979212d1bca73f4d44d).
  Use `bw_web_v2026.11.5.tar.gz` for S3, SHA-256
  `fe02e89015cc97632db06f9f785c189dc421f021f4cbfc9749ef0162ca52c99d`.
  The Docker image digest is a separate pin. The Lambda ZIP includes only
  a placeholder. Verify the downloaded release files before extraction.

```sh
gh release verify 1.38.0 --repo dani-garcia/vaultwarden
gh release verify-asset v2026.11.5 bw_web_v2026.11.5.tar.gz --repo dani-garcia/bw_web_builds
shasum -a 256 -c sha256sums.txt
```

## Migration audit

The [catalog test](../src/db/dsql_migrations/tests.rs) replays all 61
PostgreSQL migrations and compares the results with the DSQL path. It covers
the squashed baseline, backdated migrations, column types and defaults,
effective nullability, keys, cascades and indexes. The 11 existing DSQL
migrations stay unchanged. Seven forward phases dated 2026-12-20 cover
historical differences and the 13 new upstream scripts.

| Upstream change | DSQL treatment |
| --- | --- |
| Earlier SSO and collection changes | Add missing `sso_auth.code_response_error` and `sso_users.created_at`. Use migration time in UTC for unknown SSO creation times. Restore both `manage` defaults and fill only missing grants with false. Repair null policy revisions in UTC. |
| Earlier reference constraints | Restore 33 foreign keys, including archive and SSO cascades. Check for existing orphans first. Preserve all primary and unique keys. |
| Trusted devices, My Items, events and organization keys | Add three device keys, two default-collection fields, the unique organization/member index, event Send ID and organization key ID. |
| Sends and email verification | Delete only ownerless Sends as upstream does. Set password-protected Sends to type 1 and open Sends to type 2. Fill missing hide-email flags with false. Add emails and the OTP table with cascades. Remove the obsolete organization column. |
| V2, recovery, passkeys | Add user security fields, both upgrade tokens, signature keys and WebAuthn credentials with upstream uniqueness and cascading references. Clear stale user key IDs once. Clients repopulate them. |
| Custom roles | Default all ten permissions to false, preserving memberships and explicit grants. |
| Cipher long text and MySQL column types | Both are no-ops for PostgreSQL and DSQL. Check DSQL row and key size limits during rehearsal. |

The [DSQL runner](../src/db/dsql_migrations.rs) submits one DDL statement
at a time, separate from data updates and the Diesel ledger. Each new
backfill statement affects at most 100 rows. DSQL supports setting defaults
but lacks `ALTER COLUMN SET NOT NULL`. Six validated checks enforce required
fields on existing tables. New tables declare native constraints. The runner
adds existing-table constraints as `NOT VALID`, validates each asynchronously
and waits for success, including the My Items index build. It records a phase
only after success. See AWS documentation for
[DDL](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/working-with-ddl.html),
[ALTER TABLE](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/alter-table-syntax-support.html),
[foreign keys](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/working-with-foreign-key-constraints.html),
[asynchronous indexes](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/working-with-create-index-async.html)
and [transaction limits](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/CHAP_quotas.html).

## Rehearsal and go/no-go checks

1. Verify AWS profile `vaultwarden`, identity, region and stack. Resolve
   `Database`, `ApiFunction`, `DataBucket`, `WebVaultAssetsBucket` and `CDN`
   from the current stack. Confirm a healthy stack and both live versions.
   Preserve the deployed Lambda ZIP, configuration, stack parameters and web
   bucket contents securely. Record checksums without logging secrets.
2. Verify successful AWS Backup recovery points for DSQL and S3. The
   template makes scheduled backups optional. Check whether
   [DSQL point-in-time recovery](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/point-in-time-recovery.html)
   is enabled and confirm its actual recovery window. It is off by default
   and restores to a **new** cluster. Rehearse a restore into isolation and
   verify access to the matching objects and encryption keys. A local SQL
   dump or a Git backup branch cannot establish current recoverability.
3. Run the runbook's source checks and the following against a disposable
   PostgreSQL database with schema creation privileges. The tests roll back
   their private schemas. They substitute synchronous PostgreSQL DDL for
   AWS jobs. A rehearsal on a restored DSQL cluster remains necessary.

   ```sh
   DSQL_MIGRATION_TEST_DATABASE_URL=postgresql://localhost/vaultwarden_test \
     cargo test --locked --profile ci --features aws -- --include-ignored
   cargo build --locked --profile ci --features aws
   ```

4. On the isolated restore, run [preflight](preflight-1.38.0.sql) with a
   read-only SQL client configured to stop on error. Compare the 11 versions
   through `20261007120100` with the checked-in DSQL directories. Investigate
   every ledger discrepancy and nonzero orphan count. Review any ownerless
   Sends or organization links before allowing their removal. Save aggregate
   counts. Never auto-delete unrelated orphan records.
5. With all writers stopped, run one migrator from the reviewed revision
   against the **restored** endpoint. This command exits before starting the
   HTTP server or scheduled jobs.

   ```sh
   AWS_PROFILE=vaultwarden DATABASE_URL="dsql://${DSQL_ENDPOINT:?}" \
     ./target/ci/vaultwarden migrate-dsql
   ```

   Run [verification](verify-1.38.0.sql) before any client reconnects. Require
   18 versions through `20261220100600`, 36 valid foreign keys, 6 valid checks
   and a valid unique index on `(org_uuid, default_user_uuid)`. Expect zero
   stale IDs, incomplete Sends and newly granted permissions. Reconcile user,
   membership, cipher, attachment and Send counts, including the exact number
   of approved removals. Repeat the command and confirm no further changes.
   Time the full rehearsal, including restore.
6. Rehearse the package and pinned web vault with isolated storage and test
   accounts. Test login, 2FA, passkeys, sync, editing, organization visibility,
   recovery, concurrent My Items provisioning, protected Sends, email codes
   through SES and S3 attachment transfers. Verify CloudFront viewer IP
   attribution. Include large items and bulk changes. Check DSQL conflicts,
   cascade costs and latency against the previous build. Stop for unresolved
   errors or a failed restore drill.
7. Build the final ARM64 package from the reviewed `main` tip. Follow the
   runbook to inspect a nonexecuting changeset with rollback enabled. Expect
   Lambda code and the refreshed trusted proxies. Verify the resolved
   environment stays within 4 KiB. Reject unexpected changes, replacements
   or deletions. Review the web upload dry run and retain the rollback copy.
   SAM lint flags the local ZIP path (W3002) and missing log group
   replacement policy (W3011). Verify SAM packaged the ZIP and that the
   changeset leaves the existing log group intact.

## Cutover and recovery

1. Block public traffic, drain old invocations and scheduled work, and
   prevent concurrent cold starts. Confirm writes have stopped. Take fresh
   coordinated DSQL and S3 recovery points, record the UTC boundary and
   wait until recovery is possible. Repeat preflight on production.
2. Repeat the single migrator and verification steps with the independently
   confirmed production endpoint. Keep the old Lambda offline. Startup also
   checks migrations, so do this before sending requests to the new function.
   Never run the SQL phases directly or edit the ledger by hand.
3. Execute only the reviewed changeset. Keep traffic restricted. Confirm
   stack completion, the deployed Lambda code digest, the `gitHash` field of
   `/api/config` (first eight characters of the built revision), API
   compatibility and clean startup logs. Run approved canary checks.
4. Publish the verified `web-vault/` contents using the runbook's S3
   comparison and CloudFront invalidation procedure. Verify the marker,
   HTML, main JavaScript and WASM bytes. Check an existing account can log
   in, unlock and sync before reopening. Monitor errors, conflicts, latency
   and mail delivery. Retain backup material through the observation period.
5. On failure, keep traffic blocked. Before schema changes, the original
   stack can resume unchanged. During migration inspect the ledger,
   `sys.jobs`, index validity and constraint status. Wait for active jobs.
   Resolve failed validation or an invalid index on the rehearsal copy first.
   Retry the single command only after addressing the cause. Prefer a forward
   repair once new writes exist.
6. After schema changes, CloudFormation rollback alone cannot recover
   removed data or reverse V2 or My Items changes. For a full rollback,
   restore the coordinated pre-upgrade database and S3 versions, point the
   old Lambda and its IAM grant at the restored cluster, restore the old
   web assets, invalidate CloudFront, then verify the old versions and sync.
   Preserve the failed cluster for reconciliation. Obtain approval for any
   post-cutover writes that would be lost before switching back.
