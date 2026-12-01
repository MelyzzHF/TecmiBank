import hashlib
import json
import logging
import os
import stat
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
import pymysql

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "expedientes_cartera"
BACKUP_DIR = BASE_DIR / "backups_segregados"
RESTORE_DIR = BASE_DIR / "restauracion_prueba"
MANIFEST_FILE = BACKUP_DIR / "manifest_sha256.json"
LOG_FILE = BASE_DIR / "backup_audit.log"

logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

DB_CONFIG = dict(
    host=os.environ.get("DB_HOST", "127.0.0.1"),
    user=os.environ.get("DB_USER", "root"),
    password=os.environ.get("DB_PASS") or os.environ.get("DB_PASSWORD", ""),
    database=os.environ.get("DB_NAME", "tecmibank_lab"),
    cursorclass=pymysql.cursors.DictCursor,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_sample_dossiers():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    f1 = DATA_DIR / "expediente_ana_ficticio.txt"
    f2 = DATA_DIR / "expediente_luis_ficticio.txt"
    if not f1.exists():
        f1.write_text("TECMIBANK LAB | Cliente: Ana Torres | RFC: TORA900101AB1 | Estatus: Activo\n", encoding="utf-8")
    if not f2.exists():
        f2.write_text("TECMIBANK LAB | Cliente: Luis Perez | RFC: PEGL850505CD2 | Estatus: Activo\n", encoding="utf-8")


def dump_mysql_to_json(out_path: Path) -> dict:
    conn = pymysql.connect(**DB_CONFIG)
    snapshot = {}
    counts = {}
    try:
        with conn.cursor() as cur:
            for table in ("users", "accounts", "transactions", "comments"):
                cur.execute(f"SELECT * FROM {table}")
                rows = cur.fetchall()
                snapshot[table] = rows
                counts[table] = len(rows)
    finally:
        conn.close()
    out_path.write_text(json.dumps(snapshot, default=str, indent=2, ensure_ascii=False), encoding="utf-8")
    return counts


def load_manifest() -> dict:
    if MANIFEST_FILE.exists():
        return json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    return {}


def save_manifest(data: dict):
    if MANIFEST_FILE.exists():
        os.chmod(MANIFEST_FILE, stat.S_IWRITE | stat.S_IREAD)
    MANIFEST_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def cmd_backup():
    ensure_sample_dossiers()
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    dump_file = BASE_DIR / f"tecmibank_db_{ts}.json"
    archive_name = f"tecmibank_backup_{ts}.tar.gz"
    archive_path = BACKUP_DIR / archive_name

    counts = dump_mysql_to_json(dump_file)
    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(dump_file, arcname=dump_file.name)
        tar.add(DATA_DIR, arcname="expedientes_cartera")
    dump_file.unlink()

    digest = sha256_file(archive_path)
    # Simulación de protección de solo lectura (WORM local)
    os.chmod(archive_path, stat.S_IREAD)

    manifest = load_manifest()
    manifest[archive_name] = {
        "created_utc": ts,
        "sha256": digest,
        "size_bytes": archive_path.stat().st_size,
        "tables": counts,
    }
    save_manifest(manifest)

    logging.info("BACKUP OK | archivo=%s | sha256=%s | tablas=%s", archive_name, digest, counts)
    print(f"[OK] Respaldo segregado creado: {archive_path}")
    print(f"[OK] Tablas respaldadas (MySQL tecmibank_lab): {counts}")
    print(f"[OK] Hash SHA-256 guardado en manifiesto: {digest}")
    print("[OK] Permiso de solo lectura aplicado al paquete de respaldo.")


def cmd_verify():
    manifest = load_manifest()
    if not manifest:
        print("[ERROR] No existe manifiesto. Ejecuta primero: backup")
        sys.exit(1)

    all_ok = True
    print("=== VERIFICACION DE INTEGRIDAD SHA-256 (TECMIBANK) ===")
    for name, meta in manifest.items():
        fpath = BACKUP_DIR / name
        if not fpath.exists():
            print(f"[ALERTA] Archivo faltante: {name}")
            logging.error("VERIFY FAIL | archivo faltante: %s", name)
            all_ok = False
            continue
        actual = sha256_file(fpath)
        expected = meta["sha256"]
        if actual == expected:
            print(f"[INTEGRO] {name}\n          SHA-256: {actual}")
            logging.info("VERIFY OK | archivo=%s", name)
        else:
            print(f"[ALERTA DE INTEGRIDAD - POSIBLE RANSOMWARE] {name}")
            print(f"          Esperado : {expected}")
            print(f"          Calculado: {actual}")
            logging.warning("VERIFY FAIL | posible alteracion/ransomware en %s", name)
            all_ok = False
    if not all_ok:
        print("\n[BLOQUEADO] Se detectaron respaldos alterados. NO restaurar archivos comprometidos.")


def cmd_simulate_tamper():
    manifest = load_manifest()
    if not manifest:
        print("[ERROR] Primero crea un respaldo con: backup")
        sys.exit(1)
    target_name = sorted(manifest.keys())[-1]
    target_path = BACKUP_DIR / target_name
    os.chmod(target_path, stat.S_IWRITE | stat.S_IREAD)
    with target_path.open("ab") as f:
        f.write(b"\nRANSOMWARE_SIMULATION_CORRUPTED_BYTES\n")
    logging.warning("SIMULACION RANSOMWARE | bytes alterados en %s", target_name)
    print(f"[SIMULACION] Se alteraron bytes en {target_name} simulando cifrado/corrupcion por ransomware.")
    print("             Ejecuta ahora: python parte_b\\backup_tecmibank.py verify")


def cmd_restore():
    manifest = load_manifest()
    if not manifest:
        print("[ERROR] No hay respaldos registrados.")
        sys.exit(1)
    # Buscar el respaldo mas reciente cuya firma SHA-256 siga intacta
    clean_name = None
    for name in sorted(manifest.keys(), reverse=True):
        fpath = BACKUP_DIR / name
        if fpath.exists() and sha256_file(fpath) == manifest[name]["sha256"]:
            clean_name = name
            break
    if not clean_name:
        print("[ABORTADO] Ningun respaldo paso la verificacion SHA-256. Restauracion cancelada.")
        logging.error("RESTORE ABORTED | ningun respaldo integro disponible")
        sys.exit(1)

    RESTORE_DIR.mkdir(parents=True, exist_ok=True)
    archive_path = BACKUP_DIR / clean_name
    with tarfile.open(archive_path, "r:gz") as tar:
        tar.extractall(path=RESTORE_DIR, filter="data")

    logging.info("RESTORE OK | archivo=%s | destino=%s", clean_name, RESTORE_DIR)
    print(f"[OK] Firma SHA-256 verificada para: {clean_name}")
    print(f"[OK] Datos y expedientes restaurados integramente en: {RESTORE_DIR}")
    for p in sorted(RESTORE_DIR.rglob("*")):
        if p.is_file():
            print(f"     -> {p.relative_to(RESTORE_DIR)} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    cmds = {"backup": cmd_backup, "verify": cmd_verify, "simulate-tamper": cmd_simulate_tamper, "restore": cmd_restore}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        print("Uso: python parte_b\\backup_tecmibank.py [backup | verify | simulate-tamper | restore]")
        sys.exit(1)
    cmds[sys.argv[1]]()