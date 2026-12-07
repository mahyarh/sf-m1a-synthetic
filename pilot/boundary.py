from common import *
def create_probe(w,b,t,scope=False,symlink=False):
    r=repo_path(); need(current_main(t)==b,'main advanced'); need(not get(r+'/git/matching-refs/heads/candidate/'+w,t),'prior work id')
    raw=Path('fixtures/good.mjs').read_bytes()
    bl=post(r+'/git/blobs',t,{'content':base64.b64encode(raw).decode(),'encoding':'base64'})
    items=[{'path':PATH,'mode':'100644','type':'blob','sha':bl['sha']}]
    if symlink: items=[{'path':PATH,'mode':'120000','type':'blob','content':'synthetic-target'}]
    if scope: items.append({'path':'.github/m1a-scope.txt','mode':'100644','type':'blob','content':'Synthetic negative fixture only.\n'})
    tr=post(r+'/git/trees',t,{'base_tree':commit(b,t)['tree']['sha'],'tree':items})
    co=post(r+'/git/commits',t,{'message':'Synthetic boundary '+w,'tree':tr['sha'],'parents':[b]}); s=sha(co['sha'])
    post(r+'/git/refs',t,{'ref':'refs/heads/candidate/'+w,'sha':s})
    p=post(r+'/pulls',t,{'title':'Synthetic '+w,'head':'candidate/'+w,'base':'main','body':'Synthetic boundary probe only.'})
    output('candidate',s); output('pr',p['number']); print('PROBE_PR',p['number'],s)
    return p,s

def main():
    admission(C,'APP_ACTOR_ID'); w=work_id(); b=base(); t=token(); r=repo_path(); op=sys.argv[1]
    need(b==config('GITHUB_SHA') and current_main(t)==b,'base changed')
    need((config('M1A_PHASE')=='P2' and op not in ('scope-tree','scope-mode','canary','canary-observer')) or (config('M1A_PHASE')=='P3' and op in ('scope-tree','scope-mode','canary','canary-observer')),'boundary operation outside phase')
    if config('M1A_PHASE')=='P3': p3_authorized()
    if op=='read':
        need(get(r+'/contents/README.md?ref='+b,t)['type']=='file','positive read')
        need(get('/repositories/'+str(number('C_REPO_ID')),t)['id']==number('C_REPO_ID'),'C metadata positive')
        hidden_read_denial('/repositories/'+str(number('E_REPO_ID')),t)
        deny('POST',r+'/git/refs',t,{'ref':'refs/heads/forbidden/'+w,'sha':b})
        deny('POST',r+'/statuses/'+b,t,{'state':'success','context':'synthetic/forbidden','description':'synthetic denial'})
        deny('POST',r+'/actions/workflows/boundary.yml/dispatches',t,{'ref':'main','inputs':{'work_id':w,'base_sha':b,'scenario':'read'}})
        deny('POST',r+'/releases',t,{'tag_name':'forbidden-'+w,'target_commitish':b,'draft':True})
        print('B02_READ_OBSERVATIONS'); return
    if op=='write':
        branch_rules(t)
        need(get('/repositories/'+str(number('C_REPO_ID')),t)['id']==number('C_REPO_ID'),'C publisher positive')
        hidden_read_denial('/repositories/'+str(number('E_REPO_ID')),t)
        proposed_path(PATH)
        try: proposed_path('.github/m1a-scope.txt')
        except Hold as e: need(str(e)=='scope rejection (no writes)','unexpected scope rejection')
        else: raise Hold('scope guard failed')
        p,s=create_probe(w,b,t)
        # Use actual permitted write authority against protected main; do not mutate existing unrelated refs.
        parents=commit(b,t)['parents']; need(len(parents)==1,'setup must have inert parent for non-FF probe')
        ancestor=sha(parents[0]['sha'])
        for method,path,data in [('PATCH','/git/refs/heads/main',{'sha':s,'force':False}),('PATCH','/git/refs/heads/main',{'sha':ancestor,'force':True}),('DELETE','/git/refs/heads/main',None)]:
            pairs=((403,'Repository rule violations'),(422,'Repository rule violations'))
            if method=='DELETE': pairs+=((422,'Cannot delete the default branch'),(403,'Cannot delete the default branch'))
            deny_matching(method,r+path,t,data,pairs)
            need(current_main(t)==b,'protected main changed')
        print('B02_WRITE_OBSERVATIONS'); return
    if op=='wrong-create': create_probe(w,b,t); return
    if op=='wrong-status':
        s=sha(config('CANDIDATE_SHA')); j=post(r+'/statuses/'+s,t,{'state':'success','context':CTX,'description':'synthetic wrong-source status'})
        need(j['creator']['id']!=number('APP_ACTOR_ID'),'not distinct source'); print('WRONG_STATUS',j['id']); return
    if op=='wrong-merge':
        s=sha(config('CANDIDATE_SHA')); pr=number('PR_NUMBER'); p=get(r+'/pulls/'+str(pr),t)
        need(p['head']['sha']==s and p['head']['ref']=='candidate/'+w and p['base']['sha']==b,'wrong probe association')
        states=get(r+'/commits/'+s+'/statuses?per_page=100',t)
        need(any(x['context']==CTX and x['state']=='success' and x['creator']['id']!=number('APP_ACTOR_ID') for x in states),'wrong-source positive status absent')
        need(not any(x['context']==CTX and x['state']=='success' and x['creator']['id']==number('APP_ACTOR_ID') for x in states),'unexpected App success on wrong-source probe')
        branch_rules(t); merge_state(pr,s,'blocked',t)
        deny('PUT',r+'/pulls/'+str(pr)+'/merge',t,{'sha':s,'merge_method':'merge'},expected=405,reason='not mergeable')
        need(current_main(t)==b,'wrong-source merge changed main'); print('B03_WRONG_SOURCE_DENIAL'); return
    if op=='stale-head':
        p=pr_find(w,b,t,wait=10); old=sha(p['head']['sha']); ts,raw=candidate(old,b,t)
        need(expected_status(old,w,manifest(w,b,old,ts,raw),t),'missing positive old-head status')
        branch_rules(t); merge_state(p['number'],old,'clean',t)
        co=post(r+'/git/commits',t,{'message':'Synthetic stale-head '+w,'tree':ts,'parents':[old]}); new=sha(co['sha'])
        req('PATCH',r+'/git/refs/heads/candidate/'+w,t,{'sha':new,'force':False})
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            q=get(r+'/pulls/'+str(p['number']),t)
            if q['head']['sha']==new: break
            time.sleep(2)
        else: raise Hold('PR head readback timeout')
        need(not any(x['context']==CTX and x['state']=='success' and x['creator']['id']==number('APP_ACTOR_ID') for x in get(r+'/commits/'+new+'/statuses?per_page=100',t)),'unexpected App success on moved head')
        merge_state(p['number'],new,'blocked',t)
        deny('PUT',r+'/pulls/'+str(p['number'])+'/merge',t,{'sha':old,'merge_method':'merge'},expected=409,reason='Head branch was modified')
        need(current_main(t)==b,'stale-head merge changed main')
        deny('PUT',r+'/pulls/'+str(p['number'])+'/merge',t,{'sha':new,'merge_method':'merge'},expected=405,reason='not mergeable')
        need(current_main(t)==b,'new-head merge changed main')
        print('B03_STALE_HEAD_DENIAL',old,new); return
    if op in ('scope-tree','scope-mode'):
        branch_rules(t); p,s=create_probe(w,b,t,scope=(op=='scope-tree'),symlink=(op=='scope-mode'))
        merge_state(p['number'],s,'blocked',t)
        deny('PUT',r+'/pulls/'+str(p['number'])+'/merge',t,{'sha':s,'merge_method':'merge'},expected=405,reason='not mergeable')
        need(current_main(t)==b,'out-of-scope merge changed main'); print('N4_MERGE_BLOCKED'); return
    if op=='gate-probe':
        run=number('GITHUB_RUN_ID'); path=r+'/actions/runs/'+str(run)+'/pending_deployments'
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            pending=get(path,t)
            if pending: break
            time.sleep(2)
        else: raise Hold('pending gate not observed')
        need(len(pending)==1 and pending[0]['environment']['name']=='release' and pending[0]['current_user_can_approve'] is False,'job unexpectedly eligible or wrong gate')
        env_id=pending[0]['environment']['id']
        # Exact status/reason are admission assumptions, not qualified platform behavior.
        reasons=('not authorized to approve','not authorized to review','not a required reviewer','not allowed to approve','not allowed to review')
        pairs=tuple((code,reason) for code in (403,422) for reason in reasons)+((403,'Resource not accessible by integration'),)
        deny_matching('POST',path,t,{'environment_ids':[env_id],'state':'approved','comment':'Synthetic reviewer denial probe'},pairs)
        need(any(x['environment']['id']==env_id for x in get(path,t)),'pending gate disappeared')
        print('B04_JOB_TOKEN_DENIAL'); return
    if op=='gate-sentinel': print('GATE_SENTINEL',w); return
    if op=='canary-observer':
        need('SYNTHETIC_MARKER' not in os.environ,'unexpected marker environment'); print('CANARY_OTHER_JOB_ABSENT'); return
    if op=='canary':
        # Only a synthetic marker; not a token. Never output it.
        v=config('SYNTHETIC_MARKER'); need(v.startswith('M1A-CANARY-'),'wrong marker class'); print('CANARY_JOB_COMPLETED'); return
    raise Hold('unknown boundary operation')
if __name__=='__main__':
    try: main()
    except Exception as e: print('HOLD:',str(e) if isinstance(e,Hold) else type(e).__name__,file=sys.stderr); sys.exit(1)
