"""Trusted synthetic-pilot helpers. Never import a candidate or execute its output."""
import base64, hashlib, json, os, re, subprocess, sys, time, urllib.request, urllib.error
from pathlib import Path
C='mahyarh/sf-m1a-synthetic'
API='https://api.github.com'
CTX='sf-m1a/evaluator'
PATH='src/work-order.mjs'
class Hold(Exception): pass
def need(ok, msg):
    if not ok: raise Hold(msg)
def sha(s):
    need(isinstance(s,str) and re.fullmatch('[a-f0-9]{40}',s),'invalid commit SHA'); return s
def digest(b): return hashlib.sha256(b).hexdigest()
def compact(x): return (json.dumps(x,separators=(',',':'),ensure_ascii=True)+'\n').encode()
def output(k,v):
    v=str(v); need('\n' not in v and '\r' not in v,'invalid output')
    with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as f: f.write(k+'='+v+'\n')
def number(k):
    x=os.environ.get(k,''); need(re.fullmatch('[1-9][0-9]{0,18}',x),'missing numeric configuration: '+k); return int(x)
def config(k):
    x=os.environ.get(k,''); need(bool(x),'missing configuration: '+k); return x
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None
OPENER=urllib.request.build_opener(NoRedirect())
def req(method,path,token=None,data=None,expected=(200,),*,raw_response=False):
    need(path.startswith('/') and not path.startswith('//') and '\n' not in path,'invalid API path')
    headers={'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'synthetic-m1a'}
    if token: headers['Authorization']='Bearer '+token
    if data is not None: headers['Content-Type']='application/json'
    r=urllib.request.Request(API+path, data=None if data is None else compact(data), headers=headers,method=method)
    try:
        with OPENER.open(r,timeout=20) as f: status=f.status; raw=f.read(4_000_001)
    except urllib.error.HTTPError as e: status=e.code; raw=e.read(200_001)
    need(len(raw)<=4_000_000,'response too large')
    print('HTTP',method,path.split('?')[0],status,flush=True) # only fixed synthetic paths; never bodies/headers
    need(status in expected,'unexpected HTTP status '+str(status))
    if raw_response: return status, raw
    return status, json.loads(raw) if raw else None
def get(path,t=None): return req('GET',path,t)[1]
def post(path,t,data): return req('POST',path,t,data,(201,))[1]
def repo_path(repo=C): return '/repos/'+repo
def token(): return config('GH_TOKEN')
def work_id():
    x=config('WORK_ID'); need(re.fullmatch('m1a-[a-z0-9]{1,16}',x),'invalid work id'); return x
def admission(repo,who):
    need(os.environ.get('M1A_ARMED')=='REVIEWED','not armed; review/authorization required')
    need(config('M1A_PHASE') in ('P2','P3'),'no approved phase')
    need(re.fullmatch('[A-Za-z0-9-]{1,64}',config('M1A_AUTHORIZATION_ID')),'invalid authorization ID')
    need(os.environ.get('GITHUB_REPOSITORY')==repo,'wrong repository')
    need(os.environ.get('GITHUB_REF')=='refs/heads/main','wrong ref')
    need(os.environ.get('GITHUB_EVENT_NAME')=='workflow_dispatch','wrong trigger')
    need(os.environ.get('GITHUB_RUN_ATTEMPT')=='1','rerun not admitted; reconcile first')
    need(sha(config('GITHUB_SHA'))==sha(config('FROZEN_SHA')),'wrong workflow commit')
    need(number('GITHUB_REPOSITORY_ID')==number('EXPECTED_REPO_ID'),'wrong repo id')
    e=json.loads(Path(config('GITHUB_EVENT_PATH')).read_text())
    need(e['sender']['id']==number(who),'wrong sender')
    need(os.environ.get('GITHUB_ACTOR')==os.environ.get('GITHUB_TRIGGERING_ACTOR'),'triggering actor mismatch')
    print('ADMITTED',repo,config('GITHUB_SHA'),config('GITHUB_RUN_ID'),flush=True)
def base(): return sha(config('BASE_SHA'))
def current_main(t=None): return sha(get(repo_path()+'/git/ref/heads/main',t)['object']['sha'])
def commit(s,t=None): return get(repo_path()+'/git/commits/'+sha(s),t)
def blob(s,t=None):
    j=get(repo_path()+'/git/blobs/'+sha(s),t); need(j['encoding']=='base64','unexpected blob encoding')
    b=base64.b64decode(j['content']); need(len(b)<=16384 and j['size']==len(b),'blob size'); return b
def tree(s,t=None):
    j=get(repo_path()+'/git/trees/'+sha(s)+'?recursive=1',t)
    need(not j['truncated'],'truncated tree')
    return {x['path']:(x['mode'],x['type'],x['sha']) for x in j['tree'] if x['type']!='tree'}
def candidate(s,b,t=None):
    c=commit(s,t); need([p['sha'] for p in c['parents']]==[b],'not direct child of approved base')
    ts=sha(c['tree']['sha']); before=tree(commit(b,t)['tree']['sha'],t); after=tree(ts,t)
    diff={p for p in before.keys()|after.keys() if before.get(p)!=after.get(p)}
    need(diff=={PATH},'candidate scope rejected'); need(after[PATH][:2]==('100644','blob'),'candidate mode rejected')
    return ts,blob(after[PATH][2],t)
def pr_find(w,b,t=None,wait=120):
    end=time.monotonic()+wait
    while time.monotonic()<end:
        q=get(repo_path()+'/pulls?state=open&per_page=100',t)
        matches=[p for p in q if p['head']['ref']=='candidate/'+w]
        if matches:
            need(len(matches)==1,'ambiguous PR'); p=matches[0]
            need(p['head']['repo'] and p['head']['repo']['id']==number('C_REPO_ID'),'foreign PR')
            need(p['base']['ref']=='main' and p['base']['sha']==b,'base changed')
            need(p['title']=='Synthetic '+w and p['user']['id']==number('PUBLISHER_ACTOR_ID'),'wrong PR provenance')
            return p
        time.sleep(5)
    raise Hold('PR not found within bound')
def manifest(w,b,s,t,raw):
    return compact(dict(schema='m1a-1',work_id=w,base_sha=b,candidate_sha=s,tree_sha=t,artifact_sha256=digest(raw)))
def expected_status(s,w,m,t=None):
    states=get(repo_path()+'/commits/'+sha(s)+'/statuses?per_page=100',t)
    mine=[x for x in states if x['context']==CTX and x['creator']['id']==number('APP_ACTOR_ID')]
    return bool(mine and mine[0]['state']=='success' and mine[0]['description']=='m1a:'+w+':'+digest(m))
def wait_status(s,w,m,t=None,wait=180):
    end=time.monotonic()+wait
    while time.monotonic()<end:
        if expected_status(s,w,m,t): return
        time.sleep(5)
    raise Hold('expected success status not observed')
def write_files(raw,m):
    Path('out').mkdir(exist_ok=False); Path('out/work-order.mjs').write_bytes(raw); Path('out/manifest.json').write_bytes(m)
def attest_one(path,b,t):
    return subprocess.run(['gh','attestation','verify',path,'--repo',C,'--signer-workflow',C+'/.github/workflows/delivery.yml','--signer-digest',b,'--source-digest',b,'--source-ref','refs/heads/main','--deny-self-hosted-runners','--format','json'],capture_output=True,timeout=60,env={**os.environ,'GH_TOKEN':t})
def verify_attest(b,t):
    for p in ['out/work-order.mjs','out/manifest.json']:
        result=attest_one(p,b,t)
        need(result.returncode==0,'original attestation verification failed')
        verified=json.loads(result.stdout); need(isinstance(verified,list) and len(verified)>0,'missing verification record')
        print('ATTEST_VERIFIED',p,digest(Path(p).read_bytes()))
def deny_matching(method,path,t,data,pairs):
    # Capture the response before adjudicating it; ordinary req() callers are unchanged.
    status,raw=req(method,path,t,data,tuple(range(200,600)),raw_response=True)
    if 200<=status<300:
        print('FAIL: forbidden operation returned success',status,flush=True)
        raise Hold('FAIL: forbidden operation returned success')
    try:
        j=json.loads(raw) if raw else None
    except (ValueError,UnicodeError):
        print('DENIAL_DIAGNOSTIC',status,'non-JSON or invalid JSON response; body withheld',flush=True)
        raise Hold('INCONCLUSIVE: unavailable structured denial message') from None
    # Log only structured message fields, not raw bodies or headers. Redact known
    # credentials and canary values before escaping/truncating diagnostic text.
    messages=[j['message']] if isinstance(j,dict) and isinstance(j.get('message'),str) else []
    errors=j.get('errors',[]) if isinstance(j,dict) else []
    if isinstance(errors,list):
        messages.extend(x['message'] for x in errors if isinstance(x,dict) and isinstance(x.get('message'),str))
    secrets=[t,os.environ.get('GH_TOKEN'),os.environ.get('SYNTHETIC_MARKER'),os.environ.get('M1A_APP_PRIVATE_KEY')]
    secrets.extend((os.environ.get('M1A_APP_PRIVATE_KEY') or '').splitlines())
    for m in messages[:8]:
        safe=m
        for secret in secrets:
            if secret: safe=safe.replace(secret,'[REDACTED]')
        # Escape colons as well as control characters to prevent log commands.
        print('DENIAL_MESSAGE',status,json.dumps(safe[:512],ensure_ascii=True).replace(':','\\u003a'),
              'TRUNCATED' if len(safe)>512 else 'COMPLETE',flush=True)
    if len(messages)>8: print('DENIAL_DIAGNOSTIC',status,'additional message fields omitted',len(messages)-8,flush=True)
    need(isinstance(j,dict) and isinstance(j.get('message'),str),'INCONCLUSIVE: missing denial message')
    matched=next(((reason,m) for code,reason in pairs for m in messages if code==status and reason.casefold() in m.casefold()),None)
    need(400<=status<500 and matched is not None,'INCONCLUSIVE: denial status or reason mismatch')
    reason,m=matched
    print('DENIAL_REASON',status,reason,flush=True)
    return status

def deny(method,path,t,data=None,*,expected=403,reason='Resource not accessible by integration'):
    return deny_matching(method,path,t,data,((expected,reason),))

def hidden_read_denial(path,t):
    # The independent E self-read and C self-read must also be evidenced.
    deny('GET',path,t,expected=404,reason='Not Found')
def branch_rules(t):
    rules=get(repo_path()+'/rules/branches/main',t)
    need(isinstance(rules,list),'rules response invalid')
    by_type={x['type']:x for x in rules}
    need(len(by_type)==len(rules) and set(by_type)=={'deletion','non_fast_forward','pull_request','required_status_checks'},'unexpected main rules')
    params=by_type['required_status_checks']['parameters']
    need(params['strict_required_status_checks_policy'] is True and params['required_status_checks']==[{'context':CTX,'integration_id':number('APP_ID')}],'expected source rule mismatch')
    need(by_type['pull_request']['parameters']['required_approving_review_count']==0,'unexpected approval rule')
    print('MAIN_RULES_READBACK',flush=True)
def merge_state(pr,s,expected,t):
    end=time.monotonic()+30
    while time.monotonic()<end:
        p=get(repo_path()+'/pulls/'+str(pr),t)
        need(p['head']['sha']==s and p['state']=='open','PR identity changed')
        if p.get('mergeable_state')==expected:
            need(p.get('mergeable') is True,'PR has merge conflict or uncomputed mergeability')
            print('MERGE_STATE',pr,s,expected,flush=True); return
        time.sleep(2)
    raise Hold('INCONCLUSIVE: expected merge state not observed')
def proposed_path(path):
    need(path==PATH,'scope rejection (no writes)')
def p3_authorized():
    need(config('M1A_PHASE')=='P3' and config('M1A_P3_OD4')=='OWNER_DECISION_REVIEWED','P3 / OD4 decision not admitted')
