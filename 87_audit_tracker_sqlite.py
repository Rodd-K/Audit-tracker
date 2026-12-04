# 87_audit_tracker_sqlite.py
# ============================================================================
# TOPIC   : CAPSTONE - move the audit tracker (script 72) from a JSON file to SQLite
# PROJECT : SqliteAuditManager - same behaviour, real database underneath
# ----------------------------------------------------------------------------
# THE BIG IDEA
#   Script 72 has three layers: models (Finding, Asset, Client), a service
#   (AuditManager) and an interface. Only the SERVICE knows how data is stored.
#   So to change storage we write ONE new class that INHERITS from AuditManager
#   and overrides the storage methods. The models, the report builder and the
#   GUI (script 74) keep working unchanged. That is what good OOP buys you.
#
# WHAT YOU LEARN
#   - Inheritance used for a real purpose (swap the storage, keep the rest)
#   - Polymorphism: any code that accepts an AuditManager also accepts this class
#   - Designing tables from classes: Client 1-many Asset 1-many Finding
#   - Hydrating objects from rows (building Client/Asset/Finding from SELECTs)
#   - Foreign keys + ON DELETE CASCADE + UNIQUE + CHECK constraints
#   - Schema versioning with PRAGMA user_version and numbered migrations
#   - One-time migration of an old JSON file into the database
#   - Safe backups with the sqlite3 backup API
#
# FILES NEEDED IN THE SAME FOLDER:  72_audit_findings_tracker.py  (this imports it)
#
# RUN:  python 87_audit_tracker_sqlite.py --demo
#       python 87_audit_tracker_sqlite.py --import-json audit_data.json
#       python 87_audit_tracker_sqlite.py --report "Mwangi Hardware Ltd"
#       python 87_audit_tracker_sqlite.py --db other.db --stats
# ============================================================================

import argparse
import importlib.util
import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DB_FILE = "audit_data.db"


def load_engine():
    """Import 72_audit_findings_tracker.py by file name (a module name cannot start
    with a digit, so a plain 'import 72_...' is impossible)."""
    for folder in (HERE, os.getcwd()):
        path = os.path.join(folder, "72_audit_findings_tracker.py")
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("audit_engine", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError("Could not find 72_audit_findings_tracker.py next to this script.")


engine = load_engine()


# ----------------------------------------------------------------------------
# Schema versions. Never edit an old entry once released: ADD a new one.
# PRAGMA user_version stores how many have been applied.
# ----------------------------------------------------------------------------
MIGRATIONS = [
    # version 1: the tables
    """
    CREATE TABLE clients (
        id      INTEGER PRIMARY KEY,
        name    TEXT NOT NULL UNIQUE COLLATE NOCASE,
        contact TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE assets (
        id         INTEGER PRIMARY KEY,
        client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        name       TEXT NOT NULL COLLATE NOCASE,
        asset_type TEXT NOT NULL,
        UNIQUE (client_id, name)
    );
    CREATE TABLE findings (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_id       INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        title          TEXT NOT NULL,
        severity       TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low','Info')),
        description    TEXT NOT NULL DEFAULT '',
        recommendation TEXT NOT NULL DEFAULT '',
        status         TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','In Progress','Resolved')),
        date_found     TEXT NOT NULL
    );
    """,
    # version 2: indexes added later, for speed
    """
    CREATE INDEX idx_findings_asset  ON findings (asset_id);
    CREATE INDEX idx_findings_status ON findings (status, severity);
    """,
]


class SqliteAuditManager(engine.AuditManager):
    """Drop-in replacement for AuditManager that stores everything in SQLite.

    Inherited unchanged: find_finding, build_report, export_report, _require_client
    Overridden:          clients (now a property), add_client, get_client, add_asset,
                         add_finding, update_status, save, load
    """

    def __init__(self, path=DB_FILE):
        # NOTE: we deliberately do NOT call super().__init__(): the parent would
        # try to read a JSON file. We set up only what we need.
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")           # off by default in SQLite!
        self._migrate()

    # ---- schema versioning ---------------------------------------------
    def schema_version(self):
        return self.db.execute("PRAGMA user_version").fetchone()[0]

    def _migrate(self):
        version = self.schema_version()
        if version > len(MIGRATIONS):
            raise RuntimeError(f"{self.path} was made by a newer program (schema {version}).")
        for number in range(version, len(MIGRATIONS)):
            with self.db:                                      # each step is atomic
                self.db.executescript("BEGIN;" + MIGRATIONS[number])
                self.db.execute(f"PRAGMA user_version = {number + 1}")   # PRAGMA cannot take ?

    # ---- reading: rows -> objects --------------------------------------
    @property
    def clients(self):
        """Builds Client / Asset / Finding OBJECTS from the tables every time it is
        read, so the database is always the single source of truth."""
        findings_by_asset = {}
        for r in self.db.execute("SELECT * FROM findings ORDER BY id"):
            findings_by_asset.setdefault(r["asset_id"], []).append(engine.Finding(
                r["id"], r["title"], r["severity"], r["description"],
                r["recommendation"], r["status"], r["date_found"]))
        assets_by_client = {}
        for r in self.db.execute("SELECT * FROM assets ORDER BY id"):
            assets_by_client.setdefault(r["client_id"], []).append(
                engine.Asset(r["name"], r["asset_type"], findings_by_asset.get(r["id"], [])))
        return [engine.Client(r["name"], r["contact"], assets_by_client.get(r["id"], []))
                for r in self.db.execute("SELECT * FROM clients ORDER BY id")]

    def get_client(self, name):
        row = self.db.execute("SELECT name FROM clients WHERE name = ?", (name.strip(),)).fetchone()
        if row is None:
            return None
        return next(c for c in self.clients if c.name == row["name"])

    # ---- writing: validate with the model classes, then INSERT ---------
    def add_client(self, name, contact=""):
        client = engine.Client(name, contact)                  # reuse the model's validation
        try:
            with self.db:
                self.db.execute("INSERT INTO clients (name, contact) VALUES (?, ?)",
                                (client.name, client.contact))
        except sqlite3.IntegrityError:
            raise ValueError(f"A client called '{name}' already exists.") from None
        return client

    def _client_id(self, name):
        row = self.db.execute("SELECT id FROM clients WHERE name = ?", (name.strip(),)).fetchone()
        if row is None:
            raise ValueError(f"No client called '{name}'.")
        return row["id"]

    def _asset_id(self, client_name, asset_name):
        client_id = self._client_id(client_name)
        row = self.db.execute("SELECT id FROM assets WHERE client_id = ? AND name = ?",
                              (client_id, asset_name.strip())).fetchone()
        if row is None:
            raise ValueError(f"{client_name.strip()} has no asset called '{asset_name}'.")
        return row["id"]

    def add_asset(self, client_name, asset_name, asset_type):
        client_id = self._client_id(client_name)
        asset = engine.Asset(asset_name, asset_type)
        try:
            with self.db:
                self.db.execute("INSERT INTO assets (client_id, name, asset_type) VALUES (?,?,?)",
                                (client_id, asset.name, asset.asset_type))
        except sqlite3.IntegrityError:
            raise ValueError(f"{client_name.strip()} already has an asset called '{asset.name}'.") from None
        return asset

    def add_finding(self, client_name, asset_name, title, severity,
                    description="", recommendation=""):
        asset_id = self._asset_id(client_name, asset_name)
        draft = engine.Finding(0, title, severity, description, recommendation)   # validates
        with self.db:
            cur = self.db.execute(
                "INSERT INTO findings (asset_id, title, severity, description, recommendation, "
                "status, date_found) VALUES (?,?,?,?,?,?,?)",
                (asset_id, draft.title, draft.severity, draft.description,
                 draft.recommendation, draft.status, draft.date_found))
        draft.finding_id = cur.lastrowid                       # the database chose the number
        return draft

    def update_status(self, finding_id, new_status):
        status = engine.match_choice(new_status, engine.STATUSES, "Status")
        with self.db:
            cur = self.db.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
        if cur.rowcount == 0:
            raise ValueError(f"No finding with ID {finding_id}.")
        return self.find_finding(finding_id)[2]

    # ---- the parent's JSON methods become tiny --------------------------
    def save(self):
        """Every write is already committed, so there is nothing left to save.
        The method stays so old callers (the CLI, the GUI) keep working."""
        self.db.commit()

    def load(self):
        """Nothing to load: data is read from the database on demand."""

    # ---- new abilities a JSON file could not give us ---------------------
    def import_json(self, json_path):
        """One-time migration of a script-72 JSON file. Keeps the original finding IDs.
        Everything happens in ONE transaction: all of it or none of it."""
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        clients = [engine.Client.from_dict(c) for c in data["clients"]]     # validates it all first
        counts = {"clients": 0, "assets": 0, "findings": 0}
        with self.db:
            for c in clients:
                cur = self.db.execute("INSERT INTO clients (name, contact) VALUES (?,?)", (c.name, c.contact))
                counts["clients"] += 1
                for a in c.assets:
                    acur = self.db.execute("INSERT INTO assets (client_id, name, asset_type) VALUES (?,?,?)",
                                           (cur.lastrowid, a.name, a.asset_type))
                    counts["assets"] += 1
                    for f in a.findings:
                        self.db.execute(
                            "INSERT INTO findings (id, asset_id, title, severity, description, recommendation, "
                            "status, date_found) VALUES (?,?,?,?,?,?,?,?)",
                            (f.finding_id, acur.lastrowid, f.title, f.severity, f.description,
                             f.recommendation, f.status, f.date_found))
                        counts["findings"] += 1
            wanted = int(data.get("next_finding_id", 1)) - 1          # never reuse old numbers
            row = self.db.execute("SELECT seq FROM sqlite_sequence WHERE name = 'findings'").fetchone()
            if row is None:
                self.db.execute("INSERT INTO sqlite_sequence (name, seq) VALUES ('findings', ?)", (wanted,))
            elif row["seq"] < wanted:
                self.db.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'findings'", (wanted,))
        return counts

    def statistics(self):
        """Dashboard numbers straight from SQL instead of Python loops."""
        rows = self.db.execute(
            "SELECT severity, COUNT(*) AS n FROM findings WHERE status != 'Resolved' GROUP BY severity").fetchall()
        by_severity = {r["severity"]: r["n"] for r in rows}
        total = self.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        return {"open_by_severity": {s: by_severity.get(s, 0) for s in engine.SEVERITY_ORDER},
                "findings_total": total,
                "clients": self.db.execute("SELECT COUNT(*) FROM clients").fetchone()[0]}

    def backup(self, destination):
        """Consistent copy even while the database is in use (never just copy the file)."""
        target = sqlite3.connect(destination)
        try:
            self.db.backup(target)
        finally:
            target.close()

    def close(self):
        self.db.close()


# ----------------------------------------------------------------------------
def demo():
    path = "audit_demo.db"
    for leftover in (path, "audit_demo_backup.db"):
        if os.path.exists(leftover):
            os.remove(leftover)

    manager = SqliteAuditManager(path)
    print(f"1. New database {path}, schema version {manager.schema_version()}")
    engine.load_demo_data(manager)                 # the PARENT module's helper works unchanged
    print("   demo data loaded through the same methods the JSON version uses")

    print("\n2. Same report builder as script 72:\n")
    first = manager.clients[0].name
    print(manager.build_report(first))

    print("3. Update a finding, then close and reopen the program (persistence)")
    manager.update_status(1, "Resolved")
    manager.close()
    manager = SqliteAuditManager(path)
    print("   finding #1 status after reopening:", manager.find_finding(1)[2].status)

    print("\n4. Rules enforced by the database and the models")
    for label, action in [
        ("duplicate client", lambda: manager.add_client(first.upper())),
        ("unknown client", lambda: manager.add_asset("Nobody Ltd", "x", "Web")),
        ("bad severity", lambda: manager.add_finding(first, "Company website", "t", "Huge")),
        ("unknown finding", lambda: manager.update_status(9999, "Open")),
    ]:
        try:
            action()
        except ValueError as problem:
            print(f"   {label:<17} -> {problem}")

    print("\n5. Statistics straight from SQL:", manager.statistics())

    print("\n6. Backup, then cascade delete")
    manager.backup("audit_demo_backup.db")
    before = manager.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    with manager.db:
        manager.db.execute("DELETE FROM clients WHERE name = ?", (first,))
    after = manager.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    print(f"   deleting the client removed its assets and findings: {before} -> {after}")
    restored = SqliteAuditManager("audit_demo_backup.db")
    print("   the backup still has", restored.statistics()["findings_total"], "findings")
    restored.close()
    manager.close()


def main():
    parser = argparse.ArgumentParser(description="Audit tracker on SQLite (works with the 74 GUI).")
    parser.add_argument("--db", default=DB_FILE, help="database file (default %(default)s)")
    parser.add_argument("--demo", action="store_true", help="run a walk-through in audit_demo.db")
    parser.add_argument("--import-json", metavar="FILE", help="import a script-72 JSON file once")
    parser.add_argument("--report", metavar="CLIENT", help="print the report for a client")
    parser.add_argument("--stats", action="store_true", help="print dashboard numbers")
    args = parser.parse_args()

    if args.demo:
        demo()
        return
    manager = SqliteAuditManager(args.db)
    did_something = False
    if args.import_json:
        try:
            print("Imported:", manager.import_json(args.import_json))
        except (OSError, ValueError, KeyError, sqlite3.IntegrityError) as problem:
            sys.exit(f"Import failed, nothing was changed: {problem}")
        did_something = True
    if args.report:
        try:
            print(manager.build_report(args.report))
        except ValueError as problem:
            sys.exit(str(problem))
        did_something = True
    if args.stats:
        print(manager.statistics())
        did_something = True
    if not did_something:
        print(f"{args.db}: schema v{manager.schema_version()}, "
              f"{len(manager.clients)} client(s). Use --demo, --import-json, --report or --stats.")
    manager.close()


if __name__ == "__main__":
    main()

# ============================================================================
# TRY IT YOURSELF
#   1. Create a JSON file with script 72 (--demo there), then import it here and
#      compare the two reports. They should match line for line.
#   2. Add migration 3: ALTER TABLE assets ADD COLUMN owner TEXT. Run the program
#      on your OLD database and watch user_version go from 2 to 3.
#   3. Add a method delete_client(name) and test the cascade.
#   4. Add a method findings_older_than(days) using julianday('now') - julianday(date_found).
#   5. Explain why the `clients` property re-reads the database every time, and
#      what the cost is when there are 100,000 findings. How would you fix it?
# ============================================================================
