from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from .db import Base
from .models import Asset, Finding, Software, Vulnerability
from .inventory_import import load
from .nvd_import import import_file
from .analysis import analyze


def run():
    engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    load("data/demo_inventory.json", db)
    import_file("data/nvd_sample.json", db)
    analyze(db)
    findings = db.query(Finding).all()
    counts = {
        s: sum(f.status == s for f in findings)
        for s in ("confirmed", "not_affected", "insufficient_data")
    }
    return {
        "assets": db.query(Asset).count(),
        "software": db.query(Software).count(),
        "catalog_cves": db.query(Vulnerability).count(),
        "findings": len(findings),
        "statuses": counts,
        "no_candidate_software": db.query(Software).count()
        - len({f.software_id for f in findings}),
    }


if __name__ == "__main__":
    print(run())
