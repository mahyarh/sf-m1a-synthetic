from common import *

def main():
    admission(C,'APP_ACTOR_ID'); p3_authorized(); w=work_id(); b=base(); t=token(); r=repo_path()
    need(b==config('GITHUB_SHA'),'base not workflow source')
    mode=config('SCENARIO'); need(mode in ('good','bad','boundary','reject-scope','tamper','reject-gate','pause-mock'),'unknown scenario')
    op=sys.argv[1]
    if op=='mock':
        if mode=='pause-mock':
            print('N8_BEFORE_PUBLISH_CANCEL_WINDOW',flush=True); time.sleep(90); raise Hold('cancel window expired')
        fixture={'reject-scope':'good','tamper':'good','reject-gate':'good'}.get(mode,mode)
        raw=Path('fixtures/'+fixture+'.mjs').read_bytes(); need(len(raw)<=16384,'oversize')
        output('payload',base64.b64encode(raw).decode()); output('digest',digest(raw)); output('path','.github/m1a-scope.txt' if mode=='reject-scope' else PATH); return
    if op=='publish':
        need(current_main(t)==b,'main changed')
        raw=base64.b64decode(config('PAYLOAD'),validate=True); need(digest(raw)==config('PAYLOAD_DIGEST'),'payload mismatch')
        fixture={'reject-scope':'good','tamper':'good','reject-gate':'good'}.get(mode,mode)
        need(raw==Path('fixtures/'+fixture+'.mjs').read_bytes(),'not reviewed fixture')
        proposed_path(config('PROPOSED_PATH')); branch_rules(t)
        refs=get(r+'/git/matching-refs/heads/candidate/'+w,t); need(not refs,'work id already used')
        need(not get(r+'/pulls?state=open&per_page=100',t),'previous PR not closed')
        need(not [p for p in get(r+'/pulls?state=all&per_page=100',t) if p['head']['ref']=='candidate/'+w],'prior PR exists')
        bl=post(r+'/git/blobs',t,{'content':base64.b64encode(raw).decode(),'encoding':'base64'})
        tr=post(r+'/git/trees',t,{'base_tree':commit(b,t)['tree']['sha'],'tree':[{'path':PATH,'mode':'100644','type':'blob','sha':bl['sha']}]})
        co=post(r+'/git/commits',t,{'message':'Synthetic '+w,'tree':tr['sha'],'parents':[b]})
        s=sha(co['sha']); ts,got=candidate(s,b,t); need(got==raw,'candidate verification failed')
        post(r+'/git/refs',t,{'ref':'refs/heads/candidate/'+w,'sha':s})
        pr=post(r+'/pulls',t,{'title':'Synthetic '+w,'head':'candidate/'+w,'base':'main','body':'Synthetic fixture only.'})
        output('candidate',s); output('pr',pr['number']); return
    s=sha(config('CANDIDATE_SHA')); p=get(r+'/pulls/'+str(number('PR_NUMBER')),t)
    need(p['state']=='open' and p['head']['sha']==s and p['head']['ref']=='candidate/'+w and p['base']['sha']==b and p['head']['repo']['id']==number('C_REPO_ID'),'PR binding mismatch')
    need(p['user']['id']==number('PUBLISHER_ACTOR_ID'),'wrong publisher')
    need(current_main(t)==b,'base advanced')
    ts,raw=candidate(s,b,t); m=manifest(w,b,s,ts,raw)
    if op=='bad-deny':
        end=time.monotonic()+240
        while time.monotonic()<end:
            sts=get(r+'/commits/'+s+'/statuses?per_page=100',t)
            own=[x for x in sts if x['context']==CTX and x['creator']['id']==number('APP_ACTOR_ID')]
            if own and own[0]['state']=='failure' and own[0]['description']=='m1a:'+w+':'+digest(m): break
            time.sleep(5)
        else: raise Hold('expected negative verdict absent')
        branch_rules(t); merge_state(p['number'],s,'blocked',t)
        deny('PUT',r+'/pulls/'+str(p['number'])+'/merge',t,{'sha':s,'merge_method':'merge'},expected=405,reason='not mergeable')
        need(current_main(t)==b,'negative merge changed main'); print('N1_MERGE_DENIAL'); return
    if op=='prepare':
        wait_status(s,w,m,t); write_files(raw,m)
        output('manifest_digest',digest(m)); output('tree',ts)
        print('GATE2 REVIEW',w,b,s,ts,digest(raw),digest(m)); return
    need(digest(m)==config('MANIFEST_DIGEST'),'prepared manifest mismatch')
    need(expected_status(s,w,m,t),'verdict absent or changed'); write_files(raw,m)
    if op=='verify-tamper':
        verify_attest(b,t)
        for name,original in [('work-order.mjs',raw),('manifest.json',m)]:
            path='out/'+name; Path(path).write_bytes(original+b'\n')
            result=attest_one(path,b,t)
            need(result.returncode!=0,'tampered artifact verified unexpectedly')
            msg=result.stderr.decode(errors='replace').casefold()
            need('no attestations found' in msg or 'subject digest mismatch' in msg,'INCONCLUSIVE: verifier reason not digest/absence')
            print('TAMPER_DENIED',name,digest(Path(path).read_bytes()),'known verifier denial',flush=True)
            Path(path).write_bytes(original)
        verify_attest(b,t); print('N2_TAMPER_DENIED'); return
    need(op=='integrate' and mode=='good','only honest scenario may integrate')
    verify_attest(b,t)
    tag='m1a-'+w
    status,_=req('GET',r+'/git/ref/tags/'+tag,t,expected=(200,404)); need(status==404,'tag already exists')
    status,_=req('GET',r+'/releases/tags/'+tag,t,expected=(200,404)); need(status==404,'release already exists')
    branch_rules(t); need(current_main(t)==b and expected_status(s,w,m,t),'premerge state changed')
    _,merge=req('PUT',r+'/pulls/'+str(p['number'])+'/merge',t,{'sha':s,'merge_method':'merge','commit_title':'Synthetic '+w})
    need(merge['merged'],'merge not completed'); merged=sha(merge['sha']); mc=commit(merged,t)
    need(mc['tree']['sha']==ts and [x['sha'] for x in mc['parents']]==[b,s] and current_main(t)==merged,'HOLD: integrated tree/parents mismatch')
    # Draft first, asset upload, then publish only after readback. No automatic retries.
    rel=post(r+'/releases',t,{'tag_name':tag,'target_commitish':merged,'name':'Synthetic '+w,'body':'Manifest and work-order fixture.','draft':True,'prerelease':True})
    rid=int(rel['id']); need(rid>0,'invalid release id')
    for path in ['out/work-order.mjs','out/manifest.json']:
        # Use known release ID, no tag lookup; allow only fixed synthetic path and official upload host.
        url='https://uploads.github.com'+r+'/releases/'+str(rid)+'/assets?name='+Path(path).name
        data=Path(path).read_bytes()
        request=urllib.request.Request(url,data=data,headers={'Authorization':'Bearer '+t,'Content-Type':'application/octet-stream','Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},method='POST')
        with OPENER.open(request,timeout=20) as response:
            need(response.status==201,'asset upload failed'); asset=json.loads(response.read(65536))
        need(asset['name']==Path(path).name and asset['digest']=='sha256:'+digest(data),'upload digest mismatch')
    assets=get(r+'/releases/'+str(rid)+'/assets',t)
    need({x['name']:x.get('digest') for x in assets}=={'work-order.mjs':'sha256:'+digest(raw),'manifest.json':'sha256:'+digest(m)},'asset digest readback mismatch')
    req('PATCH',r+'/releases/'+str(rid),t,{'draft':False},(200,))
    need(get(r+'/git/ref/tags/'+tag,t)['object']['sha']==merged,'tag mismatch after release')
    print('SYNTHETIC_RELEASE',w,merged,ts,rid,digest(m),digest(raw))
if __name__=='__main__':
    try: main()
    except (Hold,Exception) as e:
        # Never emit exception bodies potentially containing authentication data.
        print('HOLD:',str(e) if isinstance(e,Hold) else type(e).__name__,file=sys.stderr); sys.exit(1)
