"""
CSIS 4440 G6 - Telegram + Firefox analysis helper
Usage (cmd, from the acquisition folder):
    python g6_analyze.py <extraction.tar> <label> <out_folder>
Examples:
    python g6_analyze.py rooted_full.tar rooted analysis_rooted
    python g6_analyze.py nonroot\telegram_downgrade.tar nonroot_tg analysis_nonroot
    python g6_analyze.py nonroot\firefox_downgrade.tar nonroot_ff analysis_nonroot

Works on copies only: databases are extracted from the tar into <out_folder>,
the original tar is never modified. Times are written in UTC.
"""
import csv, os, re, sqlite3, sys, tarfile, datetime as dt, shutil

TG_KEYWORDS = ["MacBook", "Serials are off", "850", "Burnaby Tech Deals", "Leaving now",
               "Grey hoodie", "stadium", "Pleasure", "bring cash", "No receipts"]
FF_KEYWORDS = ["serial", "bonsor", "deer", "central", "patterson", "macbook", "quiet"]

def utc(v, unit):
    if v is None:
        return ""
    try:
        v = int(v)
        if unit == "auto":
            unit = "ms" if v > 10**11 else "s"
        sec = v / 1000 if unit == "ms" else v
        return dt.datetime.utcfromtimestamp(sec).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(v)

def strings(blob, minlen=3):
    if not blob:
        return ""
    if isinstance(blob, str):
        return blob
    txt = blob.decode("utf-8", errors="replace")
    runs = re.findall(r"[^\x00-\x1f�]{%d,}" % minlen, txt)
    return " | ".join(r.strip() for r in runs if r.strip())

def extract(tar_path, out_dir):
    """Extract only Telegram/Firefox databases (+wal/shm/journal) from the tar."""
    found = []
    with tarfile.open(tar_path) as t:
        for m in t.getmembers():
            n = m.name
            if not m.isfile():
                continue
            if ("org.telegram.messenger" in n and re.search(r"cache4\.db(-wal|-shm|-journal)?$", n)) or \
               ("org.mozilla.firefox" in n and re.search(r"places\.sqlite(-wal|-shm|-journal)?$", n)):
                safe = n.replace("\\", "/").lstrip("/")
                if ".." in safe.split("/"):
                    continue
                dest = os.path.join(out_dir, "extracted", *safe.split("/"))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with t.extractfile(m) as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                found.append(dest)
    return found

def raw_hits(path, words):
    """Search the raw bytes of a db and its -wal for keywords (finds deleted remnants too)."""
    hits = []
    for p in [path, path + "-wal", path + "-journal"]:
        if os.path.exists(p):
            data = open(p, "rb").read()
            for w in words:
                n = data.lower().count(w.lower().encode())
                if n:
                    hits.append((os.path.basename(p), w, n))
    return hits

def work_copy(db):
    """Open a temporary copy (db + wal) so the extracted evidence copy stays untouched."""
    tmp = db + ".workcopy"
    shutil.copy(db, tmp)
    if os.path.exists(db + "-wal"):
        shutil.copy(db + "-wal", tmp + "-wal")
    return sqlite3.connect(tmp)

def columns(con, table):
    return [r[1] for r in con.execute(f"pragma table_info({table})")]

def telegram(db, label, out, summary):
    con = work_copy(db)
    acct = os.path.basename(os.path.dirname(db))
    tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
    summary.append(f"\n[Telegram] {db}\n  account folder: {acct}, tables: {len(tables)}")
    if "users" in tables:
        rows = con.execute("select uid, name from users").fetchall()
        summary.append(f"  users ({len(rows)}): " + "; ".join(f"{u}={n}" for u, n in rows[:20]))
    if "chats" in tables:
        rows = con.execute("select uid, name from chats").fetchall()
        summary.append(f"  chats ({len(rows)}): " + "; ".join(f"{u}={n}" for u, n in rows[:20]))
    if "messages_v2" in tables:
        cols = columns(con, "messages_v2")
        want = [c for c in ["mid", "uid", "date", "out", "send_state", "read_state", "media", "data"] if c in cols]
        rows = con.execute(f"select {','.join(want)} from messages_v2 order by date").fetchall()
        path = os.path.join(out, f"telegram_{label}_{acct}_messages.csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["source", "account", "date_utc"] + [c for c in want if c != "data"] + ["text_strings"])
            for r in rows:
                d = dict(zip(want, r))
                w.writerow([label, acct, utc(d.get("date"), "s")] +
                           [d.get(c) for c in want if c != "data"] + [strings(d.get("data"))])
        summary.append(f"  messages_v2: {len(rows)} rows -> {os.path.basename(path)}")
    for fn, word, n in raw_hits(db, TG_KEYWORDS):
        summary.append(f"  raw bytes: '{word}' x{n} in {fn}")
    con.close()

def firefox(db, label, out, summary):
    con = work_copy(db)
    summary.append(f"\n[Firefox] {db}")
    q = """select v.visit_date, p.url, p.title, v.visit_type
           from moz_historyvisits v join moz_places p on p.id = v.place_id order by v.visit_date"""
    rows = con.execute(q).fetchall()
    path = os.path.join(out, f"firefox_{label}_history.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["source", "visit_utc", "url", "title", "visit_type"])
        for vd, url, title, vt in rows:
            w.writerow([label, utc(vd, "auto"), url, title, vt])
    summary.append(f"  history visits: {len(rows)} -> {os.path.basename(path)}")
    rows = con.execute("""select b.dateAdded, b.title, p.url from moz_bookmarks b
                          left join moz_places p on p.id = b.fk where b.type = 1""").fetchall()
    summary.append(f"  bookmarks: {len(rows)}")
    for da, t, u in rows:
        summary.append(f"    {utc(da, 'auto')} UTC | {t} | {u}")
    tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
    for t in ["moz_places_tombstones", "moz_historyvisit_tombstones", "moz_bookmarks_deleted",
              "moz_places_metadata_search_queries"]:
        if t in tables:
            rows = con.execute(f"select * from {t}").fetchall()
            summary.append(f"  {t}: {len(rows)} rows")
            for r in rows[:30]:
                summary.append(f"    {r}")
    for fn, word, n in raw_hits(db, FF_KEYWORDS):
        summary.append(f"  raw bytes: '{word}' x{n} in {fn}")
    con.close()

def main():
    tar_path, label, out = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out, exist_ok=True)
    summary = [f"Source: {tar_path}  label: {label}  run: {dt.datetime.utcnow():%Y-%m-%d %H:%M:%S} UTC"]
    for db in extract(tar_path, out):
        if db.endswith("cache4.db"):
            telegram(db, label, out, summary)
        elif db.endswith("places.sqlite"):
            firefox(db, label, out, summary)
    text = "\n".join(summary)
    print(text)
    open(os.path.join(out, f"summary_{label}.txt"), "w", encoding="utf-8").write(text)

if __name__ == "__main__":
    main()