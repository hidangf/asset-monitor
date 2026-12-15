import os
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

URL = os.getenv("ASSET_MONITOR_DB", "sqlite:///./asset_monitor.db")
engine = create_engine(
    URL, connect_args={"check_same_thread": False} if URL.startswith("sqlite") else {}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def initialize_database():
    """Create tables and apply additive schema updates for every entry point."""
    Base.metadata.create_all(engine)

    def add_column(table, column, definition):
        if column not in {item['name'] for item in inspect(engine).get_columns(table)}:
            with engine.begin() as connection:
                connection.execute(text(f'ALTER TABLE {table} ADD COLUMN {definition}'))

    add_column('asset_connections', 'ssh_host_fingerprint', 'ssh_host_fingerprint VARCHAR(64)')
    add_column('findings', 'decision_source', 'decision_source TEXT')
    add_column('findings', 'decision_url', 'decision_url TEXT')
    add_column('vulnerability_evidence', 'cvss_version', 'cvss_version VARCHAR(8)')
    add_column('assets', 'platform', "platform VARCHAR(80) NOT NULL DEFAULT 'unknown'")
    add_column('supplier_assessments', 'platform', 'platform VARCHAR(80)')
    add_column(
        'supplier_assessments',
        'vendor',
        "vendor VARCHAR(100) NOT NULL DEFAULT 'unknown'",
    )
    with engine.begin() as connection:
        connection.execute(text('DROP INDEX IF EXISTS uq_supplier_assessment_context'))
        connection.execute(
            text(
                'CREATE UNIQUE INDEX IF NOT EXISTS uq_supplier_assessment_context '
                'ON supplier_assessments (cve_id, vendor, product, version, platform)'
            )
        )


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
