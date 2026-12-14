"""Fetch only source files in the pinned manifest and check every file before compilation."""
import concurrent.futures
import hashlib
import io
import json
from pathlib import Path
import time
import urllib.request
import zipfile


def download(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url,timeout=90) as response:
                return response.read()
        except OSError:
            if attempt==2:
                raise
            time.sleep(2**attempt)


def fetch(root):
    manifest = json.loads(Path(__file__).with_name('sources.json').read_text())
    def retrieve(repo):
        name = repo.split('/')[-1]
        info = manifest[repo]
        commit = info['commit']
        archive = None
        for path,expected in info['files'].items():
            dest = root/name/path
            if not dest.resolve().is_relative_to(root.resolve()):
                raise ValueError(path)
            if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest()==expected:
                continue
            if name=='supercop':
                raw = download(f'https://raw.githubusercontent.com/{repo}/{commit}/{path}')
            else:
                if archive is None:
                    blob = download(f'https://codeload.github.com/{repo}/zip/{commit}')
                    archive = zipfile.ZipFile(io.BytesIO(blob))
                raw = archive.read(f'{name}-{commit}/{path}')
            if hashlib.sha256(raw).hexdigest()!=expected:
                raise ValueError('Source digest mismatch: '+path)
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(raw)
        print('Verified',repo,commit[:12],flush=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        list(pool.map(retrieve,manifest))

