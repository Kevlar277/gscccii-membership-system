# GSCCCII Membership Management System

A Flask-based web application for managing GSCCCII business membership records.

## Current features
- Dashboard with total, active, other/inactive, and archived membership counts
- Membership distribution by business sector and recently updated records
- Searchable member directory and member detail pages
- Add and edit member records (staff and administrators)
- Archive membership records (administrators only; archived records are retained)
- Archived-members directory with search (administrators only)
- Restore archived records to Active status (administrators only), with confirmation and audit logging
- Success notifications after archive and restore actions
- Three access levels: Administrator, Staff, and Viewer
- Administrator account creation, role changes, and account activation/deactivation
- Audit log for logins, record changes, exports, account changes, and backups
- Excel export for staff and administrators
- Database management page with duplicate registration number review
- Consistent SQLite database backup download for local deployments

## Imported source data
The uploaded workbook's `Complete Data` sheet was used (header row 3, records from row 4). **303 records** were imported. Sector tabs were used to fill sub-sector where a registration number and business name matched. The source gender values are retained in a field whose header cell was blank. Duplicate registration numbers are preserved. Remarks-based statuses are provisional; review them against the Secretariat's official records.

## Run in VS Code (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
flask --app app create-admin
flask --app app run --debug
```
Then open `http://127.0.0.1:5000`. Create a strong, unique administrator password (15–128 characters). No default account is included.

## Roles
| Capability | Administrator | Staff | Viewer |
|---|---:|---:|---:|
| View/search member records | Yes | Yes | Yes |
| Add/edit member records | Yes | Yes | No |
| Export Excel | Yes | Yes | No |
| Archive member records | Yes | No | No |
| View archived records and restore to Active | Yes | No | No |
| Manage user accounts and roles | Yes | No | No |
| View audit log | Yes | No | No |
| Database backup and duplicate review | Yes | No | No |

Administrators can deactivate accounts and change roles. The system prevents an administrator from deactivating/demoting their own account and prevents removal of the last active administrator.

## Database and deployment
Local development uses SQLite, stored in the `instance/` directory. The local database is not included in the Git repository. Each developer maintains their own local database.

For concurrent multi-user production, deploy PostgreSQL and configure `DATABASE_URL` through the hosting provider's environment variables. The production environment must also have:

- `APP_ENV=production`
- A strong, unique `SECRET_KEY`
- `RATELIMIT_STORAGE_URI` configured with a Redis-compatible service

The initial database schema migrations are included in the `migrations/` directory. Review and apply migrations carefully when setting up or upgrading the production database. Existing SQLite membership records must be transferred using a separately tested migration process.

Store backups outside the application folder in a restricted location and periodically test restoration using a separate copy. For PostgreSQL backups, use a scheduled server-side `pg_dump` process; the in-app SQLite backup download is intentionally disabled for PostgreSQL.

Before production use, configure HTTPS, a production WSGI server, server and database access restrictions, and regular backup retention. Never use Flask debug mode in production. Review privacy, retention, access, and incident-response procedures with the Chamber. This package is an upgraded development version, not a security-certified production deployment.

## Important implementation notes
- Duplicate registration numbers are not constrained to be unique because repeats exist in the source workbook.
- The duplicate report flags groups for human review; it does not merge or delete records.
- The initial import workflow is not included. Continue using the preloaded database and Excel export until a separately tested import process is added.
- The app uses SQLAlchemy `create_all`; it does not automatically migrate arbitrary schema changes on an existing production database. Back up before upgrades and apply reviewed migrations.

## Request protection
POST forms are protected with Flask-WTF CSRF tokens. Keep the application secret key private; changing it invalidates existing login sessions.
