#!/usr/bin/env python3
"""
Extract Chinese strings from ARTEX TS/TSX source, translate them
via llama.cpp /v1/completions (no-reasoning raw endpoint), apply.
"""
import os, re, json, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).parent / "web" / "src"
MAP_FILE = Path(__file__).parent / "translations.json"
API = "http://127.0.0.1:8080/v1/completions"
MODEL = "defiant-heretic"

CN_RE = re.compile(r'[一-鿿]')

def extract_strings():
    seen = {}
    lit_re = re.compile(r'''(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|`[^`\\]*(?:\\.[^`\\]*)*`)''')
    for p in sorted(ROOT.rglob("*.ts*")):
        try: text = p.read_text(encoding="utf-8")
        except: continue
        for m in lit_re.finditer(text):
            s = m.group(0)
            inner = s[1:-1]
            if CN_RE.search(inner) and len(inner) < 400 and '\n' not in inner:
                seen.setdefault(inner, []).append(str(p.relative_to(ROOT)))
    jsx_re = re.compile(r'>([^<>{}\n]*?[一-鿿][^<>{}\n]*?)<')
    for p in sorted(ROOT.rglob("*.tsx")):
        try: text = p.read_text(encoding="utf-8")
        except: continue
        for m in jsx_re.finditer(text):
            s = m.group(1).strip()
            if s and CN_RE.search(s) and len(s) < 400:
                seen.setdefault(s, []).append(str(p.relative_to(ROOT)))
    return seen

def call_completion(prompt, max_tokens, stop):
    body = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "max_tokens": max_tokens,
        "stop": stop,
        "temperature": 0.1,
        "top_p": 0.9,
    }).encode()
    req = urllib.request.Request(API, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        d = json.loads(r.read())
    return d["choices"][0].get("text", "") or ""

PROMPT_HEADER = (
    "Translate each numbered Chinese UI string to concise natural English for a cybersecurity "
    "pentest tool. Keep English/technical terms (nmap, SQL, JWT, LLM, API, URL, HTTP, IDOR, "
    "XSS, etc.) and brand names (ARTEX, Burp, Yakit) as-is. Preserve placeholders like "
    "{name}, %s, ${x}. Keep original punctuation style. Output ONE English line per input, "
    "numbered '1.', '2.', ... same order, nothing else.\n\n"
)

def translate_batch(strings):
    # Build numbered input
    numbered = "\n".join(f"{i+1}. {s}" for i, s in enumerate(strings))
    prompt = PROMPT_HEADER + "Chinese:\n" + numbered + "\n\nEnglish:\n1."
    # Estimate output size (English tends to be ~1.5x Chinese char-count in tokens)
    total_chars = sum(len(s) for s in strings)
    max_tokens = min(3500, max(200, int(total_chars * 2) + 50 * len(strings)))
    raw = call_completion(prompt, max_tokens=max_tokens, stop=["Chinese:", "\n\nEnglish", "\n\n\n"])
    # Server gives text starting from after "1." (since we seeded that in the prompt)
    # So full output is: " <first>\n2. <second>\n3. ..."
    body = "1." + raw  # restore the seeded "1." prefix
    # Parse: split on "^\d+\. "
    out = {}
    for m in re.finditer(r'^(\d+)\.\s*(.*?)(?=^\d+\.\s|\Z)', body, re.MULTILINE | re.DOTALL):
        idx = int(m.group(1))
        txt = m.group(2).strip()
        if txt:
            out[idx] = txt
    # Reassemble in order
    result = []
    for i in range(1, len(strings) + 1):
        result.append(out.get(i, ""))
    return result

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "extract"
    if mode == "extract":
        d = extract_strings()
        strings = sorted(d.keys(), key=lambda s: (-len(s), s))
        MAP_FILE.write_text(json.dumps({s: None for s in strings}, ensure_ascii=False, indent=1))
        print(f"Found {len(strings)} distinct Chinese strings -> {MAP_FILE}")

    elif mode == "translate":
        data = json.loads(MAP_FILE.read_text())
        # shortest first = UI labels get done early so the user can preview quickly
        pending = sorted([k for k, v in data.items() if not v], key=len)
        print(f"{len(pending)} pending of {len(data)}", flush=True)
        BATCH = int(os.environ.get("BATCH", "25"))
        i = 0
        t_start = time.time()
        while i < len(pending):
            chunk = pending[i:i+BATCH]
            t0 = time.time()
            try:
                translations = translate_batch(chunk)
            except Exception as e:
                translations = []
                err = str(e)[:100]
            dt = time.time() - t0
            good = sum(1 for t in translations if t)
            if good >= len(chunk) * 0.6:  # at least 60% success
                for cn, en in zip(chunk, translations):
                    if en:
                        # Clean: strip trailing punctuation leaks, extra "\n", quoting marks
                        en = en.split("\n")[0].strip()
                        data[cn] = en
                    else:
                        data[cn] = cn  # fallback: keep original
                MAP_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1))
                elapsed = time.time() - t_start
                rate = (i + len(chunk)) / elapsed if elapsed > 0 else 0
                print(f"[{i+len(chunk):>5}/{len(pending)}] +{good}/{len(chunk)} in {dt:.1f}s "
                      f"({rate:.1f}/s)", flush=True)
                i += BATCH
            else:
                # Shrink batch
                if BATCH > 5:
                    BATCH = max(5, BATCH // 2)
                    print(f"[{i:>5}] low success ({good}/{len(chunk)}), shrinking batch -> {BATCH}", flush=True)
                else:
                    # Can't shrink more; save whatever we got and advance
                    for cn, en in zip(chunk, translations):
                        data[cn] = (en.split("\n")[0].strip() if en else cn)
                    MAP_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=1))
                    print(f"[{i:>5}] giving up on batch, forcing advance", flush=True)
                    i += len(chunk)
        print(f"done in {(time.time()-t_start):.1f}s")

    elif mode == "apply":
        data = json.loads(MAP_FILE.read_text())
        pairs = sorted(data.items(), key=lambda kv: -len(kv[0]))
        pairs = [(c, e) for c, e in pairs if e and e != c]
        print(f"Applying {len(pairs)} translations...")
        changed = 0
        for p in ROOT.rglob("*.ts*"):
            try: txt = p.read_text(encoding="utf-8")
            except: continue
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
