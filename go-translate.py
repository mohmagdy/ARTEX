#!/usr/bin/env python3
"""
Translate all Chinese string-literal content (and optionally comments) in the
ARTEX Go backend using the local llama.cpp server's raw /v1/completions
endpoint (no reasoning overhead, fast). Exact-substring replace only — never
touches Go's quoting characters, so output can't corrupt string literals.
"""
import json, re, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
API = "http://127.0.0.1:8080/v1/completions"
MODEL = "defiant-heretic"
MAP_FILE = ROOT / "go-translations.json"

CN_RE = re.compile(r'[一-鿿]')

def extract_strings(include_comments=False, skip_tests=True):
    """Extract distinct Chinese string-literal contents (not comments) from .go files."""
    seen = {}
    # Matches "..." (double-quoted, handles \" escapes) and `...` (raw, no escapes)
    lit_re = re.compile(r'"(?:[^"\\]|\\.)*"|`[^`]*`')
    for p in sorted(ROOT.rglob("*.go")):
        rel = str(p.relative_to(ROOT))
        if "web/" in rel:
            continue
        if skip_tests and "_test.go" in rel:
            continue
        try:
            txt = p.read_text(encoding="utf-8")
        except Exception:
            continue
        for m in lit_re.finditer(txt):
            s = m.group(0)
            inner = s[1:-1]
            if CN_RE.search(inner) and len(inner) < 1500:
                seen.setdefault(inner, []).append(rel)
        if include_comments:
            for m in re.finditer(r'//[ \t]*(.*)', txt):
                c = m.group(1)
                if CN_RE.search(c) and len(c) < 500:
                    seen.setdefault(c, []).append(rel + " (comment)")
    return seen

def call_completion(prompt, max_tokens, stop):
    body = json.dumps({
        "model": MODEL, "prompt": prompt, "max_tokens": max_tokens,
        "stop": stop, "temperature": 0.1, "top_p": 0.9,
    }).encode()
    req = urllib.request.Request(API, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read())["choices"][0].get("text", "") or ""

PROMPT_HEADER = (
    "Translate each numbered Chinese line to natural, concise English for a "
    "cybersecurity pentest-automation backend's source code (error messages "
    "and LLM tool-calling instructions). Keep code identifiers, %s/%d/%v "
    "format verbs, field names like vuln_type/intent_id/asset_ids, and English "
    "technical terms exactly as-is. Preserve punctuation structure (colons, "
    "semicolons). Never use a double-quote or backtick character in your "
    "output — use single quotes or omit quoting instead. Output ONE English "
    "line per input, numbered '1.', '2.', ... in the same order, nothing else.\n\n"
)

def translate_batch(strings):
    numbered = "\n".join(f"{i+1}. {s}" for i, s in enumerate(strings))
    prompt = PROMPT_HEADER + "Chinese:\n" + numbered + "\n\nEnglish:\n1."
    total_chars = sum(len(s) for s in strings)
    max_tokens = min(3800, max(200, int(total_chars * 2) + 40 * len(strings)))
    raw = call_completion(prompt, max_tokens=max_tokens, stop=["Chinese:", "\n\nEnglish", "\n\n\n"])
    body = "1." + raw
    out = {}
    for m in re.finditer(r'^(\d+)\.\s*(.*?)(?=^\d+\.\s|\Z)', body, re.MULTILINE | re.DOTALL):
        idx = int(m.group(1))
        txt = m.group(2).strip().split("\n")[0].strip()
        # Safety: strip any quote/backtick chars that slipped through
        txt = txt.replace('"', "'").replace("`", "'")
        if txt:
            out[idx] = txt
    return [out.get(i + 1, "") for i in range(len(strings))]

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "extract"
    if mode == "extract":
        include_comments = "--comments" in sys.argv
        d = extract_strings(include_comments=include_comments)
        strings = sorted(d.keys(), key=len)
        existing = {}
        if MAP_FILE.exists():
            existing = json.loads(MAP_FILE.read_text())
        merged = {s: existing.get(s) for s in strings}
        MAP_FILE.write_text(json.dumps(merged, ensure_ascii=False, indent=1))
        print(f"{len(strings)} distinct Chinese strings -> {MAP_FILE}")

    elif mode == "translate":
        import os
        data = json.loads(MAP_FILE.read_text())
        pending = sorted([k for k, v in data.items() if not v], key=len)
        print(f"{len(pending)} pending of {len(data)}", flush=True)
        BATCH = int(os.environ.get("BATCH", "20"))
        i = 0
        t0 = time.time()
        while i < len(pending):
            chunk = pending[i:i + BATCH]
            tb0 = time.time()
            try:
                translations = translate_batch(chunk)
            except Exception as e:
                translations = []
            good = sum(1 for t in translations if t)
            dt = time.time() - tb0
            if good >= max(1, len(chunk) * 0.6):
                for cn, en in zip(chunk, translations):
                    data[cn] = en if en else cn
                MAP_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1))
                elapsed = time.time() - t0
                rate = (i + len(chunk)) / elapsed if elapsed else 0
                print(f"[{i+len(chunk):>5}/{len(pending)}] +{good}/{len(chunk)} {dt:.1f}s ({rate:.2f}/s)", flush=True)
                i += BATCH
            else:
                if BATCH > 4:
                    BATCH = max(4, BATCH // 2)
                    print(f"[{i:>5}] low success, batch -> {BATCH}", flush=True)
                else:
                    for cn in chunk:
                        data[cn] = cn
                    MAP_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1))
                    i += len(chunk)
        print(f"done in {time.time()-t0:.1f}s")

    elif mode == "apply":
        data = json.loads(MAP_FILE.read_text())
        BLOCKLIST = set("个条项次等的了着过与及或而但就才也还又再仍将要应可很最更却即便在于为以向被把对从到之其该此某本可不未没非")
        pairs = sorted(data.items(), key=lambda kv: -len(kv[0]))
        pairs = [(c, e) for c, e in pairs if e and e != c]
        # Safety: never apply a standalone grammar-particle translation (it would
        # corrupt unrelated longer strings it happens to be a substring of).
        pairs = [(c, e) for c, e in pairs
                 if not (len(c.strip()) <= 2 and c.strip() and all(ch in BLOCKLIST for ch in c.strip()))]
        print(f"Applying {len(pairs)} translations...")
        changed = 0
        for p in ROOT.rglob("*.go"):
            rel = str(p.relative_to(ROOT))
            if "web/" in rel:
                continue
            try:
                txt = p.read_text(encoding="utf-8")
            except Exception:
                continue
            orig = txt
            for cn, en in pairs:
                if cn in txt:
                    txt = txt.replace(cn, en)
            if txt != orig:
                p.write_text(txt, encoding="utf-8")
                changed += 1
        print(f"Changed {changed} files")

if __name__ == "__main__":
    main()
