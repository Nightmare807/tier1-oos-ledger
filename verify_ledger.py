"""Public, read-only ledger checks. Does not require engine code or account files."""
import csv,datetime as dt,hashlib,json,math,os,re,shutil,subprocess,sys
from pathlib import Path
ZERO='0'*64
NAMES=['a','b','spy','qqq','balanced','bil']
NAV=['date','return_start_at','return_end_at','observed_at','coverage','status']+[a+'_'+b for a in NAMES for b in ('nav','ret')]+['source_row_hash','prev_hash','row_hash']
SIG=['id','signal_generated_at','signal_committed_at','us_reference_open','utc_reference_open','commitment','prev_hash','row_hash']
def check(test,msg):
    if not test: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(d):return json.dumps(d,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(r):return sha(canon({k:v for k,v in r.items() if k!='row_hash'}))
def parse(t):
    check(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',t),'UTC required')
    return dt.datetime.strptime(t,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
def read(path,cols):
    with path.open(encoding='utf-8',newline='') as f:
        rr=csv.DictReader(f)
        check(rr.fieldnames==cols,'schema mismatch')
        rows=list(rr)
    prev=ZERO
    for r in rows:
        check(set(r)==set(cols) and None not in r.values(),'malformed row')
        check(r['prev_hash']==prev and digest(r)==r['row_hash'],'broken chain')
        prev=r['row_hash']
    return rows
def hex64(h):return bool(re.fullmatch('[0-9a-f]{64}',h))
def openssl(*args):
    ex=shutil.which('openssl') or r'C:\Program Files\Git\usr\bin\openssl.exe'
    r=subprocess.run([ex,'ts',*map(str,args)],capture_output=True,timeout=20,env={**os.environ,'LC_ALL':'C'})
    check(r.returncode==0,'OpenSSL timestamp verification failed')
    return r.stdout
def check_ts(msg,resp):
    import certifi
    out=openssl('-reply','-in',resp,'-text').decode('ascii','replace')
    when=next(l.strip()[12:].strip() for l in out.splitlines() if l.strip().startswith('Time stamp:'))
    when=re.sub(r'\.\d+ GMT$',' GMT',when)
    from email.utils import parsedate_to_datetime
    time=parsedate_to_datetime(when).astimezone(dt.timezone.utc)
    openssl('-verify','-data',msg,'-in',resp,'-CAfile',certifi.where(),'-attime',int(time.timestamp()))
    return time
def verify(root):
    meta=json.loads((root/'data/FROZEN_MANIFEST.json').read_bytes())
    check(set(meta)=={'version','engine_sha256','genesis','legacy_head','legacy_count','signal_legacy_count','legacy_link','format'} and meta['version']==3,'manifest')
    check(hex64(meta['engine_sha256']) and hex64(meta['legacy_head']) and hex64(meta['legacy_link']),'fingerprints')
    rows=read(root/'data/nav_ledger.csv',NAV)
    sig=read(root/'data/signals.csv',SIG)
    check(len(rows)>=meta['legacy_count']>=1 and len(sig)>=meta['signal_legacy_count']>=1,'missing history')
    check(rows[0]['date']==meta['genesis'] and rows[meta['legacy_count']-1]['source_row_hash']==meta['legacy_head'],'legacy mismatch')
    prev={n:100. for n in NAMES}
    for i,r in enumerate(rows):
        check(hex64(r['source_row_hash']) and r['status'] in ('START','NORMAL','REVIEW','ALERT'),'invalid entry')
        if not i:
            check(r['coverage']=='GENESIS' and r['status']=='START' and not r['return_start_at'] and not r['return_end_at'],'genesis fields')
        else:
            check(r['date']>rows[i-1]['date'] and r['coverage']==('LEGACY' if i<meta['legacy_count'] else 'FORWARD_LOG'),'invalid dates')
            check(r['date']==r['return_start_at'][:10] and parse(r['return_start_at'])<parse(r['return_end_at'])<=parse(r['observed_at']),'invalid settlement window')
            if i>1:check(rows[i-1]['return_end_at']==r['return_start_at'],'missing session')
        for n in NAMES:
            v,x=[float(r[n+k]) for k in ('_nav','_ret')]
            check(math.isfinite(v) and math.isfinite(x) and v>0 and x>-1,'invalid numbers')
            check(abs(v-prev[n]*(1+x))<=0.000002 and (i or x==0),'NAV mismatch')
            prev[n]=v
    seen=set()
    for i,r in enumerate(sig,1):
        check(str(i)==r['id'] and hex64(r['commitment']) and r['commitment'] not in seen,'duplicate or invalid signal')
        seen.add(r['commitment'])
        ts=parse(r['signal_committed_at'])
        if i>1: check(ts>=parse(sig[i-2]['signal_committed_at']),'signal sequence')
        if r['signal_generated_at']:check(parse(r['signal_generated_at'])<=ts,'signal clock')
        elif i>meta['signal_legacy_count']:raise ValueError('missing generation time')
        parse(r['us_reference_open']);parse(r['utc_reference_open'])
    folder=root/'timestamp_proofs'
    proofs=sorted(folder.glob('*.json'))
    check(len(proofs)>0 and len(proofs)==len(list(folder.glob('*.tsr'))),'missing proof')
    last=ZERO; a=b=0; times=[]; signed=[]
    for j,m in enumerate(proofs,1):
        check(m.stem==f'{j:06d}','missing anchor')
        obj=json.loads(m.read_bytes())
        check(set(obj)=={'ledger','signals','row_count','signal_count','manifest','previous','run_at','previous_publication'} and obj['previous']==last,'anchor fields')
        check(obj['manifest']==sha(canon(meta)),'manifest changed')
        nx,ny=obj['row_count'],obj['signal_count']
        check(a<=nx<=len(rows) and b<=ny<=len(sig),'invalid counts')
        check(obj['ledger']==rows[nx-1]['row_hash'] and obj['signals']==sig[ny-1]['row_hash'],'head mismatch')
        when=check_ts(m,m.with_suffix('.tsr'))
        check(when>=parse(obj['run_at'])-dt.timedelta(seconds=120) and (not signed or when>=signed[-1]),'clock mismatch')
        times.extend([when]*(ny-b));signed.append(when)
        a,b=nx,ny;last=sha(m.read_bytes())
    check((a,b)==(len(rows),len(sig)),'unanchored data')
    return rows,sig,times,signed
if __name__=='__main__':
    r,s,t,p=verify(Path(__file__).resolve().parent)
    print(f'PASS · NAV {len(r)} · commitments {len(s)} · timestamps {len(p)}')
    print('Public integrity and arithmetic only. No order execution or strategy certification.')
