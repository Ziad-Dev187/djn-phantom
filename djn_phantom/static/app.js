const CSRF=document.querySelector('meta[name=csrf]').content;
/* Inline event handlers are not used anywhere: the page runs under a
   strict Content-Security-Policy. Buttons carry
   data-action (and optional data-arg / data-arg2) and this delegated
   listener calls the named function. */
function actionArg(v){return v===undefined?undefined:(/^-?\d+$/.test(v)?Number(v):v)}
document.addEventListener('click',e=>{
  const el=e.target.closest('[data-action]');if(!el)return;
  const fn=window[el.dataset.action];
  if(typeof fn==='function')fn(actionArg(el.dataset.arg),actionArg(el.dataset.arg2),el)});
document.addEventListener('change',e=>{
  const el=e.target;
  if(el.dataset&&el.dataset.recipeIndex!==undefined){
    recipeChain[Number(el.dataset.recipeIndex)].arg=el.value;recipeSyncJson();return}
  const target=el.closest?el.closest('[data-change]'):null;if(!target)return;
  const fn=window[target.dataset.change];
  if(typeof fn==='function')fn(target.value,target)});
function copyCommand(arg,arg2,el){
  navigator.clipboard.writeText(el.previousElementSibling.textContent)}
let currentChallenge=null;
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function api(path,opts={}){opts.headers=Object.assign({'Content-Type':'application/json','X-Phantom-CSRF':CSRF},opts.headers||{});
  const r=await fetch(path,opts);const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d}
function show(el,obj){document.getElementById(el).innerHTML='<pre>'+esc(JSON.stringify(obj,null,2))+'</pre>'}
function fail(el,e){document.getElementById(el).innerHTML='<p class="err">'+esc(e.message)+'</p>'}
function cmdRow(c){return '<div class="cmd"><code>'+esc(c)+'</code><button class="ghost" data-action="copyCommand">Copy</button></div>'}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('#tabs button').forEach(x=>x.classList.remove('active'));
  document.querySelectorAll('section.tab').forEach(x=>x.classList.remove('active'));
  b.classList.add('active');document.getElementById('tab-'+b.dataset.tab).classList.add('active');
  if(b.dataset.tab==='tools')loadTools();if(b.dataset.tab==='web')loadChecklists();
  if(b.dataset.tab==='challenges')loadChallenges();if(b.dataset.tab==='dashboard')loadStats();
  if(b.dataset.tab==='competition')loadCompetition();
  if(b.dataset.tab==='crack')loadCrack();if(b.dataset.tab==='playbooks')loadPlaybooks();
  if(b.dataset.tab==='training')loadTraining();if(b.dataset.tab==='guide')loadGuide();
  if(b.dataset.tab==='agents')loadAgents();if(b.dataset.tab==='recipes')loadRecipeEditor();
  if(b.dataset.tab==='flashcards')loadFlashcards();
  if(b.dataset.tab==='snippets')loadSnippets();});
function gotoTab(name){document.querySelector('#tabs button[data-tab="'+name+'"]').click()}
async function loadStats(){try{const d=await api('/api/stats');const s=d.stats;
  document.getElementById('stats').innerHTML=
   [['Challenges',s.challenges],['Solved',s.solved],['Points (solved)',s.points_solved],
    ['Flags recorded',s.flags],['Loot items',s.loot],['Notes',s.notes]]
   .map(x=>'<div class="card"><div class="stat">'+x[1]+'</div><div class="muted">'+x[0]+'</div></div>').join('');
  document.getElementById('security').innerHTML=
   'Encryption backend: <code>'+esc(d.vault.backend)+'</code> | Key source: <code>'+esc(d.vault.key_source)+
   '</code> | cryptography library: <code>'+(d.vault.cryptography_available?'available':'not installed (stdlib construction in use)')+
   '</code><br>File integrity: '+esc(d.integrity.message);
 }catch(e){fail('security',e)}}
async function loadChallenges(){try{const d=await api('/api/challenges');
  if(!d.challenges.length){document.getElementById('ch-list').innerHTML='No challenges yet. Create the first one above.';return}
  document.getElementById('ch-list').innerHTML='<table><tr><th>Name</th><th>Category</th><th>Points</th><th>Status</th><th>Target</th><th></th></tr>'+
   d.challenges.map(c=>'<tr><td>'+esc(c.name)+'</td><td>'+esc(c.category)+'</td><td>'+c.points+
   '</td><td><span class="pill">'+esc(c.status)+'</span></td><td>'+esc(c.target)+
   '</td><td><button class="ghost" data-action="openChallenge" data-arg="'+c.id+'">Open</button></td></tr>').join('')+'</table>';
 }catch(e){fail('ch-list',e)}}
async function addChallenge(){try{const d=await api('/api/challenges',{method:'POST',body:JSON.stringify({
  name:document.getElementById('ch-name').value,category:document.getElementById('ch-cat').value,
  points:document.getElementById('ch-points').value,target:document.getElementById('ch-target').value,
  flag_format:document.getElementById('ch-flagfmt').value})});
  document.getElementById('ch-msg').innerHTML='<p class="ok">Challenge created.</p>';
  loadChallenges();openChallenge(d.id);}catch(e){fail('ch-msg',e)}}
async function openChallenge(id){currentChallenge=id;try{const d=await api('/api/challenges/'+id);
  document.getElementById('ch-detail').style.display='block';
  document.getElementById('ch-detail-title').textContent=d.challenge.name;
  document.getElementById('ch-status').value=d.challenge.status;
  document.getElementById('writeup-link').href='/api/challenges/'+id+'/writeup';
  document.getElementById('pack-link').href='/api/challenges/'+id+'/pack';
  show('ch-detail-body',d);}catch(e){fail('ch-detail-body',e)}}
async function setStatus(){await api('/api/challenges/'+currentChallenge+'/status',{method:'POST',
  body:JSON.stringify({status:document.getElementById('ch-status').value})});openChallenge(currentChallenge);loadChallenges()}
async function addNote(){await api('/api/challenges/'+currentChallenge+'/notes',{method:'POST',
  body:JSON.stringify({body:document.getElementById('ch-note').value})});openChallenge(currentChallenge)}
async function addFlag(){const d=await api('/api/challenges/'+currentChallenge+'/flags',{method:'POST',
  body:JSON.stringify({flag:document.getElementById('ch-flag').value})});
  alert(d.duplicate?'This flag is already recorded.':'Flag recorded (encrypted at rest).');openChallenge(currentChallenge)}
async function addLoot(){await api('/api/challenges/'+currentChallenge+'/loot',{method:'POST',
  body:JSON.stringify({kind:document.getElementById('loot-kind').value,
  label:document.getElementById('loot-label').value,value:document.getElementById('loot-value').value})});
  openChallenge(currentChallenge)}
async function upload(path,inputId,outId,render){const f=document.getElementById(inputId).files[0];
  if(!f){fail(outId,new Error('Select a file first.'));return}
  document.getElementById(outId).innerHTML='<p class="muted">Analysing...</p>';
  try{const r=await fetch(path,{method:'POST',headers:{'X-Phantom-CSRF':CSRF,'X-Filename':f.name},
    body:await f.arrayBuffer()});const d=await r.json();if(!r.ok)throw new Error(d.error||r.status);
    render(d)}catch(e){fail(outId,e)}}
function runTriage(){upload('/api/triage','triage-file','triage-out',d=>{const t=d.triage;
  document.getElementById('triage-out').innerHTML='<h3>'+esc(t.filename)+' - '+esc(t.type)+'</h3>'+
  '<p>Size '+t.size+' bytes | Entropy '+t.entropy+' | Suggested category <span class="pill">'+esc(t.suggested_category)+'</span></p>'+
  '<p>SHA-256 <code>'+esc(t.sha256)+'</code></p>'+
  (t.possible_flags.length?'<p class="ok">Possible flags: '+t.possible_flags.map(esc).join(', ')+'</p>':'')+
  '<h4>Next steps</h4><ul>'+t.next_steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ul><pre>'+esc(JSON.stringify(t,null,2))+'</pre>'})}
function runApk(){upload('/api/apk','apk-file','apk-out',d=>{const a=d.apk;const m=a.manifest||{};
  document.getElementById('apk-out').innerHTML='<h3>'+esc(a.filename)+' - '+esc(a.framework)+'</h3>'+
  '<p>Package <code>'+esc(m.package||'unknown')+'</code> | Files '+a.file_count+
  ' | DEX '+(a.dex_files.join(', ')||'none')+' | Architectures '+(a.architectures.join(', ')||'none')+'</p>'+
  '<h4>Findings</h4><ul>'+(a.findings.map(f=>'<li>['+esc(f.severity)+'] '+esc(f.title)+': '+esc(f.detail)+'</li>').join('')||'<li>None.</li>')+'</ul>'+
  '<h4>Permissions</h4><ul>'+((m.permissions||[]).map(p=>'<li><code>'+esc(p)+'</code></li>').join('')||'<li>None parsed.</li>')+'</ul>'+
  '<h4>Report (Markdown)</h4><pre>'+esc(d.report_markdown)+'</pre>'})}
async function runDecode(){try{show('decode-out',await api('/api/decode',{method:'POST',
  body:JSON.stringify({text:document.getElementById('decode-in').value})}))}catch(e){fail('decode-out',e)}}
async function runHash(){try{show('hash-out',await api('/api/hash-id',{method:'POST',
  body:JSON.stringify({hash:document.getElementById('hash-in').value})}))}catch(e){fail('hash-out',e)}}
async function runXor(){try{show('xor-out',await api('/api/xor',{method:'POST',
  body:JSON.stringify({data:document.getElementById('xor-in').value})}))}catch(e){fail('xor-out',e)}}
async function runJwt(){try{show('jwt-out',await api('/api/jwt',{method:'POST',
  body:JSON.stringify({token:document.getElementById('jwt-in').value})}))}catch(e){fail('jwt-out',e)}}
async function runRsa(){try{const g=id=>document.getElementById(id).value;
  show('rsa-out',await api('/api/rsa',{method:'POST',body:JSON.stringify(
  {n:g('rsa-n'),e:g('rsa-e'),c:g('rsa-c'),p:g('rsa-p'),q:g('rsa-q'),d:g('rsa-d')})}))}catch(e){fail('rsa-out',e)}}
async function runTarget(){try{const ports=document.getElementById('tg-ports').value.split(',').map(s=>s.trim()).filter(Boolean);
  const d=await api('/api/target',{method:'POST',body:JSON.stringify(
   {target:document.getElementById('tg-target').value,ports})});
  let h='<h3>Recon plan for '+esc(d.target)+'</h3>';
  d.recon.forEach(r=>{h+='<p><strong>'+esc(r.stage)+'</strong> <span class="muted">'+esc(r.note)+'</span></p>'+cmdRow(r.command)});
  d.playbooks.forEach(p=>{h+='<h3>Port '+p.port+' - '+esc(p.service)+'</h3><ul>'+
    p.checklist.map(i=>'<li>'+esc(i)+'</li>').join('')+'</ul>'+p.commands.map(cmdRow).join('')});
  document.getElementById('target-out').innerHTML=h;}catch(e){fail('target-out',e)}}
async function runShells(){try{const d=await api('/api/reverse-shells',{method:'POST',body:JSON.stringify(
  {lhost:document.getElementById('rs-host').value,lport:document.getElementById('rs-port').value})});
  document.getElementById('rs-out').innerHTML=d.shells.map(s=>'<p><strong>'+esc(s.name)+'</strong></p>'+cmdRow(s.command)).join('');
 }catch(e){fail('rs-out',e)}}
async function runFfuf(){try{const d=await api('/api/ffuf',{method:'POST',body:JSON.stringify(
  {url:document.getElementById('ffuf-url').value,wordlist:document.getElementById('ffuf-wl').value})});
  document.getElementById('ffuf-out').innerHTML=d.commands.map(c=>'<p><strong>'+esc(c.title)+'</strong></p>'+cmdRow(c.command)).join('');
 }catch(e){fail('ffuf-out',e)}}
async function loadChecklists(){try{const d=await api('/api/web-checklists');
  document.getElementById('web-checklists').innerHTML=Object.values(d.checklists).map(c=>
   '<div class="card"><h2>'+esc(c.title)+'</h2><ul>'+c.items.map(i=>'<li>'+esc(i)+'</li>').join('')+'</ul></div>').join('');
 }catch(e){fail('web-checklists',e)}}
async function loadTools(){try{const d=await api('/api/tools');
  document.getElementById('tools-out').innerHTML='<table><tr><th>Tool</th><th>Category</th><th>Status</th><th>Install</th></tr>'+
   d.tools.map(t=>'<tr><td><code>'+esc(t.name)+'</code></td><td>'+esc(t.category)+'</td><td>'+
   (t.installed?'<span class="ok">Installed</span> <span class="muted">'+esc(t.path)+'</span>':'<span class="bad">Missing</span>')+
   '</td><td>'+(t.install_command?'<code>'+esc(t.install_command)+'</code>':'')+'</td></tr>').join('')+'</table>';
 }catch(e){fail('tools-out',e)}}
async function setCompetition(){try{show('comp-out',await api('/api/competition',{method:'POST',
  body:JSON.stringify({name:document.getElementById('comp-name').value,
  ends_at:document.getElementById('comp-ends').value})}))}catch(e){fail('comp-out',e)}}
async function loadCompetition(){try{const d=await api('/api/competition');
  let h='<p>Competition: <strong>'+esc(d.name||'(not set)')+'</strong>';
  if(d.seconds_remaining!==null&&d.seconds_remaining!==undefined){
    const s=Math.max(0,d.seconds_remaining);
    h+=' | Remaining: '+Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m '+s%60+'s'+(d.ended?' (ended)':'');}
  h+=' | Points available: '+d.points_available+'</p><h3>Priority queue</h3>';
  h+='<table><tr><th>Challenge</th><th>Category</th><th>Points</th><th>Status</th><th>Priority</th></tr>'+
   d.priority_queue.map(c=>'<tr><td>'+esc(c.name)+'</td><td>'+esc(c.category)+'</td><td>'+c.points+
   '</td><td>'+esc(c.status)+'</td><td>'+c.priority+'</td></tr>').join('')+'</table>';
  document.getElementById('comp-out').innerHTML=h;}catch(e){fail('comp-out',e)}}
async function ctfdConfig(){try{show('ctfd-out',await api('/api/ctfd/config',{method:'POST',
  body:JSON.stringify({base_url:document.getElementById('ctfd-url').value,
  token:document.getElementById('ctfd-token').value})}));
  document.getElementById('ctfd-token').value='';}catch(e){fail('ctfd-out',e)}}
async function ctfdImport(){try{show('ctfd-out',await api('/api/ctfd/import',{method:'POST',
  body:JSON.stringify({details:true})}))}catch(e){fail('ctfd-out',e)}}
async function ctfdScoreboard(){try{show('ctfd-out',await api('/api/ctfd/scoreboard'))}catch(e){fail('ctfd-out',e)}}
async function ctfdSubmit(){try{show('ch-extra',await api(
  '/api/challenges/'+currentChallenge+'/ctfd-submit',{method:'POST',
  body:JSON.stringify({flag:document.getElementById('ch-flag').value})}));
  openChallenge(currentChallenge)}catch(e){fail('ch-extra',e)}}
async function challengeSimilar(){try{show('ch-extra',
  await api('/api/challenges/'+currentChallenge+'/similar'))}catch(e){fail('ch-extra',e)}}
async function importPack(){const f=document.getElementById('pack-file').files[0];
  if(!f){fail('pack-out',new Error('Select a pack file first.'));return}
  try{const pack=JSON.parse(await f.text());
   show('pack-out',await api('/api/packs/import',{method:'POST',body:JSON.stringify(
    {pack,passphrase:document.getElementById('pack-pass').value})}));}
  catch(e){fail('pack-out',e)}}
async function runSimilar(){try{show('similar-out',await api('/api/similar',{method:'POST',
  body:JSON.stringify({query:document.getElementById('similar-q').value,
  sha256:document.getElementById('similar-sha').value})}))}catch(e){fail('similar-out',e)}}
async function runTerminal(){try{const d=await api('/api/terminal/run',{method:'POST',
  body:JSON.stringify({command:document.getElementById('term-cmd').value,
  confirm:document.getElementById('term-confirm').checked,
  challenge_id:document.getElementById('term-ch').value||null,
  timeout:document.getElementById('term-timeout').value})});
  document.getElementById('term-out').innerHTML='<p>Exit code: '+esc(d.returncode)+
   (d.timed_out?' (timed out)':'')+(d.flags_found.length?
   ' | <span class="ok">Flags found: '+d.flags_found.map(esc).join(', ')+'</span>':'')+
   '</p><pre>'+esc(d.output)+'</pre>';}catch(e){fail('term-out',e)}}
async function sandboxCommand(){try{show('sb-out',await api('/api/sandbox/command',{method:'POST',
  body:JSON.stringify({path:document.getElementById('sb-path').value,
  confirm:document.getElementById('sb-confirm').checked,
  confirm_root:document.getElementById('sb-root').checked})}))}catch(e){fail('sb-out',e)}}
async function sandboxRun(){try{show('sb-out',await api('/api/sandbox/run',{method:'POST',
  body:JSON.stringify({path:document.getElementById('sb-path').value,
  confirm:document.getElementById('sb-confirm').checked,
  confirm_root:document.getElementById('sb-root').checked})}))}catch(e){fail('sb-out',e)}}
async function fileB64(id){const f=document.getElementById(id).files[0];
  if(!f)throw new Error('Select a file first.');
  const buf=new Uint8Array(await f.arrayBuffer());let s='';
  for(let i=0;i<buf.length;i+=32768)s+=String.fromCharCode.apply(null,buf.subarray(i,i+32768));
  return btoa(s)}
async function hexDump(){try{const d=await api('/api/hex/dump',{method:'POST',
  body:JSON.stringify({data:await fileB64('hex-a'),length:8192})});
  document.getElementById('hex-out').innerHTML='<p>Size '+d.size+' | SHA-256 <code>'+esc(d.sha256)+'</code></p><pre>'+
   d.rows.map(r=>r.offset.toString(16).padStart(8,'0')+'  '+r.hex.padEnd(47)+'  '+r.ascii).join('\n')+'</pre>';
 }catch(e){fail('hex-out',e)}}
async function hexEntropy(){try{const d=await api('/api/hex/entropy',{method:'POST',
  body:JSON.stringify({data:await fileB64('hex-a')})});
  document.getElementById('hex-out').innerHTML='<p>Overall entropy: '+d.overall+
   ' bits/byte</p><pre>'+esc(d.ascii_chart)+'\n'+esc(JSON.stringify(d.blocks))+'</pre>';
 }catch(e){fail('hex-out',e)}}
async function hexDiff(){try{show('hex-out',await api('/api/hex/diff',{method:'POST',
  body:JSON.stringify({a:await fileB64('hex-a'),b:await fileB64('hex-b')})}))}catch(e){fail('hex-out',e)}}
async function hexEdit(){try{const d=await api('/api/hex/edit',{method:'POST',
  body:JSON.stringify({data:await fileB64('hex-a'),edits:[{
   offset:Number(document.getElementById('hex-offset').value),
   hex:document.getElementById('hex-bytes').value}]})});
  const a=document.createElement('a');
  a.href='data:application/octet-stream;base64,'+d.data_base64;
  a.download='edited-copy.bin';a.click();
  show('hex-out',{size:d.size,edits_applied:d.edits_applied,
   sha256_before:d.sha256_before,sha256_after:d.sha256_after});}catch(e){fail('hex-out',e)}}
async function crackCreate(){try{await api('/api/crack/jobs',{method:'POST',
  body:JSON.stringify({hash:document.getElementById('crack-hash').value,
  tool:document.getElementById('crack-tool').value,
  format:document.getElementById('crack-format').value,
  wordlist:document.getElementById('crack-wl').value,
  challenge_id:document.getElementById('crack-ch').value||null})});
  loadCrack()}catch(e){fail('crack-out',e)}}
async function loadCrack(){try{const d=await api('/api/crack/jobs');
  let h='<p class="muted">john: '+(d.crackers.john.installed?'installed':'missing')+
   ' | hashcat: '+(d.crackers.hashcat.installed?'installed':'missing')+'</p>';
  h+='<table><tr><th>Job</th><th>Tool</th><th>Status</th><th>Cracked</th><th></th></tr>'+
   d.jobs.map(j=>'<tr><td>#'+j.id+'</td><td>'+esc(j.tool)+'</td><td>'+esc(j.status)+
   '</td><td>'+esc(j.cracked||'')+'</td><td><button class="ghost" data-action="crackRun" data-arg="'+j.id+
   '">Run (confirm)</button></td></tr>').join('')+'</table>';
  document.getElementById('crack-out').innerHTML=h;}catch(e){fail('crack-out',e)}}
async function crackRun(id){if(!confirm('Run this cracking job on this machine?'))return;
  try{show('crack-out',await api('/api/crack/jobs/'+id+'/run',{method:'POST',
   body:JSON.stringify({confirm:true})}));}catch(e){fail('crack-out',e)}}
async function loadPlaybooks(){try{const d=await api('/api/playbooks');
  document.getElementById('pb-list').innerHTML=d.playbooks.map(p=>
   '<button class="ghost tight" data-action="openPlaybook" data-arg="'+esc(p.key)+'">'+
   esc(p.title)+'</button>').join('');}catch(e){fail('pb-list',e)}}
async function openPlaybook(key){try{const t=document.getElementById('pb-target').value;
  const d=await api('/api/playbooks/'+key+(t?'?target='+encodeURIComponent(t):''));
  document.getElementById('pb-out').innerHTML='<h3>'+esc(d.title)+'</h3><ul>'+
   d.items.map(i=>'<li>'+esc(i)+'</li>').join('')+'</ul>'+d.commands.map(cmdRow).join('');
 }catch(e){fail('pb-out',e)}}
async function oobStart(){try{show('oob-out',await api('/api/oob/start',{method:'POST',
  body:JSON.stringify({host:document.getElementById('oob-host').value,
  port:document.getElementById('oob-port').value,
  allow_remote:document.getElementById('oob-remote').checked})}))}catch(e){fail('oob-out',e)}}
async function oobStatus(){try{show('oob-out',await api('/api/oob/status'))}catch(e){fail('oob-out',e)}}
async function oobStop(){try{show('oob-out',await api('/api/oob/stop',{method:'POST',body:'{}'}))}catch(e){fail('oob-out',e)}}

function val(id){return document.getElementById(id).value}
function checked(id){return document.getElementById(id).checked}
async function setMode(mode){try{const d=await api('/api/mode',{method:'POST',
  body:JSON.stringify({mode})});applyMode(d)}catch(e){alert(e.message)}}
function applyMode(d){document.body.classList.toggle('pro',d.mode==='pro');
  document.getElementById('ui-mode').value=d.mode}
async function loadMode(){try{applyMode(await api('/api/mode'))}catch(e){}}
async function loadGuide(){try{const d=await api('/api/mode');
  let h='<h3>Guided steps</h3>'+Object.entries(d.guided_steps).map(([k,steps])=>
   '<p><strong>'+esc(k)+'</strong></p><ol>'+steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ol>').join('');
  h+='<h3>Glossary</h3><table>'+Object.entries(d.glossary).map(([k,v])=>
   '<tr><td><strong>'+esc(k)+'</strong></td><td>'+esc(v)+'</td></tr>').join('')+'</table>';
  document.getElementById('guide-out').innerHTML=h}catch(e){fail('guide-out',e)}}
async function teamStart(){try{show('team-out',await api('/api/team/start',{method:'POST',
  body:JSON.stringify({passphrase:val('team-pass'),host:val('team-host'),
  port:val('team-port'),allow_remote:checked('team-remote')})}))}catch(e){fail('team-out',e)}}
async function teamSync(){try{show('team-out',await api('/api/team/sync',{method:'POST',
  body:JSON.stringify({base_url:val('team-url'),passphrase:val('team-pass'),
  member:val('team-member')})}))}catch(e){fail('team-out',e)}}
async function teamStatus(){try{show('team-out',await api('/api/team/status'))}catch(e){fail('team-out',e)}}
async function teamStop(){try{show('team-out',await api('/api/team/stop',{method:'POST',body:'{}'}))}catch(e){fail('team-out',e)}}
async function loadTraining(){try{const d=await api('/api/training');const p=d.progress;
  let h='<p>XP: <strong>'+p.xp+'</strong> | Solved '+p.solved+'/'+p.total+
   ' | Badges: '+esc(p.badges.join(', ')||'none')+
   ' | Daily: '+esc(p.daily.title)+' ('+esc(p.daily.date)+')</p>';
  h+='<p class="muted">Skill tree: '+p.skill_tree.map(n=>esc(n.title)+
   ' ('+n.solved_in_category+(n.unlocked?', unlocked':', locked')+')').join(' · ')+'</p>';
  h+=d.challenges.map(c=>'<div class="card"><strong>'+esc(c.title)+'</strong> '+
   '<span class="pill">'+esc(c.category)+' · level '+c.level+' · '+c.xp+' XP</span> '+
   (c.solved?'<span class="ok">Solved</span>':'')+
   '<p>'+esc(c.prompt)+'</p><p class="muted guide">Hint: '+esc(c.hint)+'</p>'+
   '<input id="tr-'+c.key+'" placeholder="phantom{...}">'+
   '<button class="action" data-action="trainingSubmit" data-arg="'+esc(c.key)+'">Submit flag</button></div>').join('');
  document.getElementById('training-out').innerHTML=h}catch(e){fail('training-out',e)}}
async function trainingSubmit(key){try{const d=await api('/api/training/submit',{method:'POST',
  body:JSON.stringify({key,flag:val('tr-'+key)})});
  alert(d.correct?('Correct. XP awarded: '+d.xp_awarded):'Incorrect flag.');
  loadTraining()}catch(e){alert(e.message)}}
async function apkDynTools(){try{show('dyn-out',await api('/api/apk-dynamic/tools'))}catch(e){fail('dyn-out',e)}}
async function apkDyn(){try{const d=await api('/api/apk-dynamic/templates',{method:'POST',
  body:JSON.stringify({apk_path:val('dyn-apk'),package:val('dyn-pkg')})});
  let h='<h3>Commands</h3>'+Object.entries(d.commands).map(([k,v])=>
   '<p class="muted">'+esc(k)+'</p>'+cmdRow(v)).join('');
  h+='<h3>Repack plan</h3>'+d.repack.steps.map(s=>'<p>'+esc(s.step)+'</p>'+cmdRow(s.command)).join('');
  h+='<p class="err">'+esc(d.repack.warning)+'</p>';
  h+='<h3>Frida scripts</h3>'+Object.entries(d.frida_scripts).map(([k,v])=>
   '<p class="muted">'+esc(k)+'</p><pre>'+esc(v)+'</pre>').join('');
  h+='<h3>Network security config</h3><pre>'+esc(d.network_config)+'</pre>';
  document.getElementById('dyn-out').innerHTML=h}catch(e){fail('dyn-out',e)}}
async function apkPatch(){try{const d=await api('/api/apk-dynamic/patch-manifest',{method:'POST',
  body:JSON.stringify({manifest:val('dyn-manifest'),debuggable:checked('dyn-debug'),
  cleartext:checked('dyn-clear')})});
  document.getElementById('dyn-patch-out').innerHTML='<pre>'+esc(d.patched)+'</pre>'}
 catch(e){fail('dyn-patch-out',e)}}
async function httpSend(){try{let headers={};try{headers=JSON.parse(val('http-headers')||'{}')}
  catch(e){throw new Error('Headers must be a JSON object.')}
  show('http-out',await api('/api/http/send',{method:'POST',body:JSON.stringify({
  method:val('http-method'),url:val('http-url'),headers,body:val('http-body'),
  confirm:checked('http-confirm'),challenge_id:val('http-ch')||null})}))}
 catch(e){fail('http-out',e)}}
async function httpHistory(){try{show('http-out',await api('/api/http/history'))}catch(e){fail('http-out',e)}}
async function httpCompare(){try{show('http-cmp-out',await api('/api/http/compare',{method:'POST',
  body:JSON.stringify({first:val('http-first'),second:val('http-second')})}))}
 catch(e){fail('http-cmp-out',e)}}
async function httpHar(){try{show('http-cmp-out',await api('/api/http/har',{method:'POST',
  body:JSON.stringify({har:val('http-har')})}))}catch(e){fail('http-cmp-out',e)}}
async function runOsint(){try{const d=await api('/api/osint',{method:'POST',
  body:JSON.stringify({kind:val('osint-kind'),target:val('osint-target')})});
  if(d.results){document.getElementById('osint-out').innerHTML=d.results.map(r=>
   '<p>'+esc(r.query||r.site||r.label||'')+'<br><a style="color:var(--toxic)" target="_blank" rel="noopener" href="'+
   esc(r.url)+'">'+esc(r.url)+'</a></p>').join('')}else show('osint-out',d)}
 catch(e){fail('osint-out',e)}}
async function osintExif(){try{const f=document.getElementById('osint-file').files[0];
  if(!f)throw new Error('Select a JPEG photo first.');
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';
  buf.forEach(b=>bin+=String.fromCharCode(b));
  show('osint-out',await api('/api/osint/exif',{method:'POST',
  body:JSON.stringify({data:btoa(bin)})}))}catch(e){fail('osint-out',e)}}
async function aiConfig(){try{show('hint-out',await api('/api/hints/config',{method:'POST',
  body:JSON.stringify({api_key:val('ai-key'),endpoint:val('ai-endpoint'),
  model:val('ai-model')})}))}catch(e){fail('hint-out',e)}}
async function getHint(){try{const d=await api('/api/hints',{method:'POST',
  body:JSON.stringify({category:val('hint-cat'),level:val('hint-level'),
  context:val('hint-context'),include_context:checked('hint-consent')})});
  document.getElementById('hint-out').innerHTML='<p><span class="pill">'+esc(d.source)+
  ' · level '+d.level+'</span></p><p>'+esc(d.hint)+'</p>'}catch(e){fail('hint-out',e)}}
async function pluginVerify(){try{show('pl-out',await api('/api/plugins/verify',{method:'POST',
  body:JSON.stringify({path:val('pl-path'),hmac_key:val('pl-key')})}))}catch(e){fail('pl-out',e)}}
async function pluginRun(){try{let payload={};try{payload=JSON.parse(val('pl-payload')||'{}')}
  catch(e){throw new Error('Payload must be JSON.')}
  show('pl-out',await api('/api/plugins/run',{method:'POST',body:JSON.stringify({
  path:val('pl-path'),hmac_key:val('pl-key'),payload,confirm:checked('pl-confirm')})}))}
 catch(e){fail('pl-out',e)}}
async function runNetmap(){try{const d=await api('/api/netmap',{method:'POST',
  body:JSON.stringify({xml:val('nm-xml')})});
  document.getElementById('nm-out').innerHTML=d.svg+
  '<pre>'+esc(JSON.stringify(d.network,null,2))+'</pre>'}catch(e){fail('nm-out',e)}}
/* Drag-and-drop recipe editor (JSON view stays in sync) */
let recipeChain=[{op:'base64_decode',arg:''},{op:'extract_flags',arg:''}];
let recipeOps=[];
function recipeSyncJson(){document.getElementById('rc-steps').value=
  JSON.stringify(recipeChain)}
function recipeSyncFromJson(){try{recipeChain=JSON.parse(val('rc-steps'))
  .map(s=>typeof s==='string'?{op:s,arg:''}:{op:s.op,arg:s.arg||''});
  renderRecipeChain()}catch(e){fail('rc-out',new Error('Steps must be a JSON list.'))}}
function renderRecipeChain(){const box=document.getElementById('rc-chain');
  if(!box)return;
  box.innerHTML=recipeChain.length?recipeChain.map((s,i)=>
   '<div class="recipe-step" draggable="true" data-index="'+i+'">'+
   '<span class="muted">'+(i+1)+'.</span><strong>'+esc(s.op)+'</strong>'+
   '<input placeholder="argument (if required)" value="'+esc(s.arg)+
   '" data-recipe-index="'+i+'">'+
   '<button class="ghost" data-action="recipeRemove" data-arg="'+i+'">Remove</button></div>').join('')
   :'<span class="muted">No steps. Add operations from the palette.</span>';
  box.querySelectorAll('.recipe-step').forEach(el=>{
    el.addEventListener('dragstart',e=>{el.classList.add('dragging');
      e.dataTransfer.setData('text/plain',el.dataset.index)});
    el.addEventListener('dragend',()=>el.classList.remove('dragging'));
    el.addEventListener('dragover',e=>e.preventDefault());
    el.addEventListener('drop',e=>{e.preventDefault();
      const from=Number(e.dataTransfer.getData('text/plain'));
      const to=Number(el.dataset.index);
      if(from===to)return;
      const moved=recipeChain.splice(from,1)[0];
      recipeChain.splice(to,0,moved);renderRecipeChain()});});
  recipeSyncJson()}
function recipeAdd(op){recipeChain.push({op,arg:''});renderRecipeChain()}
function recipeRemove(i){recipeChain.splice(i,1);renderRecipeChain()}
async function loadRecipeEditor(){try{const d=await api('/api/recipes');
  recipeOps=d.operations;
  document.getElementById('rc-palette').innerHTML=recipeOps.map(o=>
   '<button class="ghost" title="'+esc(o.label)+'" data-action="recipeAdd" data-arg="'+esc(o.key)+
   '">'+esc(o.key)+'</button>').join('');
  renderRecipeChain()}catch(e){fail('rc-out',e)}}
function recipeSteps(){return recipeChain}
async function recipeRun(){try{show('rc-out',await api('/api/recipes/run',{method:'POST',
  body:JSON.stringify({steps:recipeSteps(),input:val('rc-input')})}))}catch(e){fail('rc-out',e)}}
async function recipeSave(){try{show('rc-out',await api('/api/recipes/save',{method:'POST',
  body:JSON.stringify({name:val('rc-name'),steps:recipeSteps()})}))}catch(e){fail('rc-out',e)}}
async function recipeList(){try{show('rc-out',await api('/api/recipes'))}catch(e){fail('rc-out',e)}}
async function recipeExport(){try{show('rc-out',await api('/api/recipes/export',{method:'POST',
  body:JSON.stringify({name:val('rc-name')})}))}catch(e){fail('rc-out',e)}}

async function loadAgents(){try{const d=await api('/api/agents/specialists');
  document.getElementById('ag-list').innerHTML=d.specialists.map(s=>
   '<label class="check"><input type="checkbox" class="ag-spec" value="'+s.key+
   '" checked> '+esc(s.title)+'</label>').join('')+
   '<p class="muted">Provider: '+(d.configured?'configured (AI panel)':
   'not configured (offline panel)')+'</p>'}catch(e){fail('ag-list',e)}}
async function runAgents(){try{
  const specialists=[...document.querySelectorAll('.ag-spec:checked')].map(x=>x.value);
  const d=await api('/api/agents/run',{method:'POST',body:JSON.stringify({
   challenge_id:val('ag-ch')||null,context:val('ag-context'),specialists,
   consent:checked('ag-consent')})});
  let h='<p>Source: <span class="pill">'+esc(d.source)+'</span> Confirmed '+
   d.summary.confirmed+' | Leads '+d.summary.lead+' | False positives '+
   d.summary['false-positive']+'</p><p class="muted">'+esc(d.note)+'</p>';
  h+='<table><tr><th>Specialist</th><th>Finding</th><th>Classification</th>'+
   '<th>Critic reason</th><th>Proposed action (approval required)</th></tr>'+
   d.findings.map(f=>'<tr><td>'+esc(f.specialist)+'</td><td><strong>'+
   esc(f.title)+'</strong><br><span class="muted">'+esc(f.detail)+
   '</span></td><td><span class="pill">'+esc(f.classification)+
   '</span></td><td>'+esc(f.critic_reason)+'</td><td>'+
   esc(f.proposed_action)+'</td></tr>').join('')+'</table>';
  document.getElementById('ag-out').innerHTML=h}catch(e){fail('ag-out',e)}}
async function loadGraph(){try{const d=await api('/api/attack-graph',{method:'POST',
  body:JSON.stringify({challenge_id:val('gr-ch'),xml:val('gr-xml')})});
  document.getElementById('gr-out').innerHTML=d.svg;
  document.querySelectorAll('#gr-out .graph-node').forEach(n=>n.onclick=()=>{
   document.getElementById('gr-detail').innerHTML='<strong>'+
   esc(n.dataset.label)+'</strong> ('+esc(n.dataset.kind)+') '+
   esc(n.dataset.detail||'')});
 }catch(e){fail('gr-out',e)}}
function downloadGraph(format){const id=val('gr-ch');
  if(!id){fail('gr-detail',new Error('Enter a challenge id first.'));return}
  window.location='/api/challenges/'+id+'/attack-graph?format='+format}
function credServices(){return val('cr-services').split(',').map(s=>s.trim()).filter(Boolean)}
async function credPlan(){try{const d=await api('/api/cred-reuse/plan',{method:'POST',
  body:JSON.stringify({challenge_id:val('cr-ch'),services:credServices(),
  max_attempts:val('cr-max'),delay_seconds:val('cr-delay')})});
  const p=d.plan;
  document.getElementById('cr-out').innerHTML='<p class="err">'+esc(p.warning)+
   '</p><p>'+p.attempt_count+' attempt(s), estimated '+p.estimated_seconds+
   's at '+p.delay_seconds+'s delay.</p>'+p.attempts.map(a=>
   '<p class="muted">'+esc(a.service)+' · '+esc(a.username)+
   (a.executable_via_gate?' · via safe gate':' · template only')+'</p>'+
   cmdRow(a.display_command)).join('')}catch(e){fail('cr-out',e)}}
async function credRun(){try{show('cr-out',await api('/api/cred-reuse/run',{method:'POST',
  body:JSON.stringify({challenge_id:val('cr-ch'),services:credServices(),
  confirm:checked('cr-confirm'),max_attempts:val('cr-max'),
  delay_seconds:val('cr-delay')})}))}catch(e){fail('cr-out',e)}}
async function credAttempts(){try{show('cr-out',await api(
  '/api/cred-reuse/attempts?challenge_id='+encodeURIComponent(val('cr-ch'))))}
 catch(e){fail('cr-out',e)}}
async function credGenerate(){try{show('cr-gen-out',await api('/api/cred-reuse/generate',
  {method:'POST',body:JSON.stringify({
  names:val('cr-names').split('\n').filter(Boolean),
  words:val('cr-words').split('\n').filter(Boolean)})}))}
 catch(e){fail('cr-gen-out',e)}}
async function apkDeepPlan(){try{const d=await api('/api/apk-deep/plan',{method:'POST',
  body:JSON.stringify({apk_path:val('ad-apk'),package:val('ad-pkg'),
  avd:val('ad-avd'),serial:val('ad-serial')})});
  let h='<h3>Emulator and device orchestration</h3>';
  h+=d.emulator.steps.map((s,i)=>'<p>'+esc(s.step)+
   (s.warning?' <span class="err">'+esc(s.warning)+'</span>':'')+'</p>'+
   cmdRow(s.command)+(s.argv?
   '<label class="check"><input type="checkbox" id="ad-confirm-'+i+'"> Confirm this step</label>'+
   '<button class="ghost" data-action="apkDeepRun" data-arg="'+i+'">Run through safe gate</button>':'')).join('');
  window._apkDeepSteps=d.emulator.steps;
  h+='<h3>Application data extraction</h3><p class="muted">'+esc(d.data.note)+'</p>'+
   d.data.steps.map(s=>'<p>'+esc(s.step)+'</p>'+cmdRow(s.command)).join('');
  h+='<h3>Frida memory strings</h3><p class="muted">'+esc(d.memory.note)+'</p>'+
   d.memory.commands.map(cmdRow).join('')+'<pre>'+esc(d.memory.script)+'</pre>';
  document.getElementById('ad-out').innerHTML=h}catch(e){fail('ad-out',e)}}
async function apkDeepRun(i){try{const step=window._apkDeepSteps[i];
  show('ad-out',await api('/api/apk-deep/run',{method:'POST',body:JSON.stringify({
  argv:step.argv,confirm:checked('ad-confirm-'+i),
  challenge_id:val('ad-ch')||null})}))}catch(e){fail('ad-out',e)}}
async function apkDeepParse(){try{show('ad-parse-out',await api('/api/apk-deep/parse',
  {method:'POST',body:JSON.stringify({kind:val('ad-kind'),text:val('ad-text'),
  package:val('ad-pkg')})}))}catch(e){fail('ad-parse-out',e)}}
loadMode();

/* Ctrl+K command palette */
const paletteItems=[];
document.querySelectorAll('#tabs button').forEach(b=>paletteItems.push(
  {label:'Module: '+b.textContent,action:()=>gotoTab(b.dataset.tab)}));
fetch('/api/tools').then(r=>r.json()).then(d=>d.tools.forEach(t=>paletteItems.push(
  {label:'Tool: '+t.name+' ('+t.category+')',action:()=>gotoTab('tools')}))).catch(()=>{});
fetch('/api/web-checklists').then(r=>r.json()).then(d=>Object.values(d.checklists)
  .forEach(c=>paletteItems.push({label:'Web checklist: '+c.title,action:()=>gotoTab('web')}))).catch(()=>{});
fetch('/api/playbooks').then(r=>r.json()).then(d=>d.playbooks.forEach(p=>paletteItems.push(
  {label:'Playbook: '+p.title,action:()=>{gotoTab('playbooks');openPlaybook(p.key)}}))).catch(()=>{});
function renderPalette(q){const items=paletteItems.filter(i=>
  i.label.toLowerCase().includes(q.toLowerCase())).slice(0,12);
  document.getElementById('palette-items').innerHTML=items.map((i,n)=>
   '<div class="palette-item'+(n===0?' sel':'')+'" data-n="'+n+'">'+esc(i.label)+'</div>').join('');
  document.querySelectorAll('.palette-item').forEach((el,n)=>el.onclick=()=>{
   document.getElementById('palette').classList.remove('open');items[n].action()});}
document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();
    const p=document.getElementById('palette');p.classList.toggle('open');
    if(p.classList.contains('open')){const inp=document.getElementById('palette-input');
      inp.value='';renderPalette('');inp.focus();}}
  if(e.key==='Escape')document.getElementById('palette').classList.remove('open');});
document.getElementById('palette-input').addEventListener('input',e=>renderPalette(e.target.value));
document.getElementById('palette').addEventListener('click',e=>{
  if(e.target.id==='palette')e.target.classList.remove('open')});
loadStats();

function runStego(){upload('/api/stego','stego-file','stego-out',d=>{
  document.getElementById('stego-out').innerHTML=(d.spectrogram_svg||'')+
  '<pre>'+esc(JSON.stringify(d.stego,null,2))+'</pre>'+
  (d.commands||[]).map(c=>cmdRow(c.command||c)).join('')})}
async function stegoTools(){try{show('stego-out',await api('/api/stego/tools'))}catch(e){fail('stego-out',e)}}
async function forensicsTools(){try{show('fo-out',await api('/api/forensics/tools'))}catch(e){fail('fo-out',e)}}
async function forensicsCommands(){try{show('fo-out',await api('/api/forensics/commands',
  {method:'POST',body:JSON.stringify({image:val('fo-image'),rules:val('fo-rules'),
  target:val('fo-target')})}))}catch(e){fail('fo-out',e)}}
async function forensicsParse(){try{show('fo-out',await api('/api/forensics/parse',
  {method:'POST',body:JSON.stringify({kind:val('fo-kind'),text:val('fo-text')})}))}catch(e){fail('fo-out',e)}}
async function forensicsIocs(){try{show('fo-out',await api('/api/forensics/iocs',
  {method:'POST',body:JSON.stringify({text:val('fo-text')})}))}catch(e){fail('fo-out',e)}}
async function forensicsTimeline(){try{const d=await api('/api/forensics/timeline',
  {method:'POST',body:JSON.stringify({sources:[{name:'pasted',format:'text',
  content:val('fo-text')}]})});
  document.getElementById('fo-out').innerHTML='<pre>'+esc(d.markdown)+'</pre>'}
  catch(e){fail('fo-out',e)}}
function runFirmware(){upload('/api/firmware','fw-file','fw-out',
  d=>show('fw-out',d.firmware))}
async function firmwareQemu(){try{show('fw-out',await api('/api/firmware/qemu',
  {method:'POST',body:JSON.stringify({arch:val('fw-arch')})}))}catch(e){fail('fw-out',e)}}
async function firmwareTools(){try{show('fw-out',await api('/api/firmware/tools'))}catch(e){fail('fw-out',e)}}
async function runCryptoAdv(){try{let list=[];try{list=JSON.parse(val('ca-list')||'[]')}
  catch(e){throw new Error('Pairs/moduli must be a JSON list.')}
  const action=val('ca-action');
  show('ca-out',await api('/api/crypto-adv',{method:'POST',body:JSON.stringify({
  action,n:val('ca-n'),e:val('ca-e'),c:val('ca-c'),c1:val('ca-c'),c2:val('ca-c2'),
  a:val('ca-a'),b:val('ca-b'),pairs:list,moduli:list,
  plaintext:val('ca-plain'),algo:val('ca-algo'),hash:val('ca-hash'),
  original_len:val('ca-origlen'),append:val('ca-append'),
  secret_len:val('ca-secretlen')?Number(val('ca-secretlen')):null})}))}
  catch(e){fail('ca-out',e)}}
async function runMapping(){try{const d=await api('/api/mapping/finding',
  {method:'POST',body:JSON.stringify({text:val('map-text')})});
  document.getElementById('map-out').innerHTML='<pre>'+esc(d.markdown)+'</pre>'}
  catch(e){fail('map-out',e)}}
async function mappingChecklist(){try{show('map-out',await api('/api/mapping/checklist',
  {method:'POST',body:JSON.stringify({key:val('map-checklist')})}))}catch(e){fail('map-out',e)}}
async function mappingPlaybook(){try{show('map-out',await api('/api/mapping/playbook',
  {method:'POST',body:JSON.stringify({key:val('map-playbook')})}))}catch(e){fail('map-out',e)}}
async function loadFlashcards(){try{const d=await api('/api/flashcards');
  document.getElementById('fc-out').innerHTML=
  '<p>Total '+d.stats.total+' | Due '+d.stats.due+' | Mature '+d.stats.mature+'</p>'+
  (d.due.length?d.due.map(c=>'<div class="card"><strong>'+esc(c.front)+'</strong>'+
  '<details><summary>Show answer</summary><p>'+esc(c.back)+'</p></details>'+
  [0,1,2,3,4,5].map(g=>'<button class="ghost" data-action="flashcardReview" data-arg="'+c.id+'" data-arg2="'+g+'">'+g+'</button>').join(' ')+'</div>').join('')
  :'<p class="muted">No cards due.</p>')}catch(e){fail('fc-out',e)}}
async function flashcardReview(id,grade){try{await api('/api/flashcards/review',
  {method:'POST',body:JSON.stringify({id,grade})});loadFlashcards()}catch(e){fail('fc-out',e)}}
async function flashcardAdd(){try{await api('/api/flashcards/add',{method:'POST',
  body:JSON.stringify({front:val('fc-front'),back:val('fc-back'),
  tags:val('fc-tags')})});loadFlashcards()}catch(e){fail('fc-out',e)}}
async function flashcardSeed(){try{show('fc-out',await api('/api/flashcards/generate',
  {method:'POST',body:'{}'}));}catch(e){fail('fc-out',e)}}
async function flashcardFromNotes(){try{show('fc-out',await api('/api/flashcards/generate',
  {method:'POST',body:JSON.stringify({challenge_id:val('fc-ch')})}))}catch(e){fail('fc-out',e)}}
async function loadSnippets(){try{const q=val('sn-q');
  const d=await api('/api/snippets'+(q?'?q='+encodeURIComponent(q):''));
  document.getElementById('sn-out').innerHTML=d.snippets.length?
  d.snippets.map(s=>'<div class="card"><strong>'+esc(s.name)+'</strong> '+
  '<span class="pill">'+esc(s.language)+'</span><pre>'+esc(s.body)+'</pre></div>').join('')
  :'<p class="muted">No snippets yet. Seed the examples or add one.</p>'}
  catch(e){fail('sn-out',e)}}
async function snippetAdd(){try{await api('/api/snippets/add',{method:'POST',
  body:JSON.stringify({name:val('sn-name'),body:val('sn-body'),
  language:val('sn-lang'),tags:val('sn-tags')})});loadSnippets()}catch(e){fail('sn-out',e)}}
async function snippetSeed(){try{await api('/api/snippets/seed',
  {method:'POST',body:'{}'});loadSnippets()}catch(e){fail('sn-out',e)}}
function snippetVars(){return JSON.parse(val('sn-vars')||'{}')}
async function snippetRender(){try{show('sn-out',await api('/api/snippets/render',
  {method:'POST',body:JSON.stringify({name:val('sn-name'),
  variables:snippetVars()})}))}catch(e){fail('sn-out',e)}}
async function snippetRun(){try{show('sn-out',await api('/api/snippets/run',
  {method:'POST',body:JSON.stringify({name:val('sn-name'),
  variables:snippetVars(),confirm:checked('sn-confirm')})}))}catch(e){fail('sn-out',e)}}
async function ocrStatus(){try{show('ocr-out',await api('/api/ocr/status'))}catch(e){fail('ocr-out',e)}}
async function runOcr(){try{const f=document.getElementById('ocr-file').files[0];
  if(!f)throw new Error('Select an image first.');
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';
  for(let i=0;i<buf.length;i+=8192){bin+=String.fromCharCode.apply(null,
  buf.subarray(i,i+8192))}
  show('ocr-out',await api('/api/ocr',{method:'POST',body:JSON.stringify({
  data:btoa(bin),filename:f.name,confirm:checked('ocr-confirm'),
  language:val('ocr-lang')})}))}catch(e){fail('ocr-out',e)}}
async function intelStatus(){try{show('intel-out',await api('/api/intel/status'))}catch(e){fail('intel-out',e)}}
async function intelConfig(){try{show('intel-out',await api('/api/intel/config',
  {method:'POST',body:JSON.stringify({provider:val('intel-provider'),
  api_key:val('intel-key'),api_id:val('intel-id')})}));
  document.getElementById('intel-key').value=''}catch(e){fail('intel-out',e)}}
async function intelShodanHost(){try{show('intel-out',await api('/api/intel/shodan-host',
  {method:'POST',body:JSON.stringify({ip:val('intel-ip'),
  confirm:checked('intel-confirm')})}))}catch(e){fail('intel-out',e)}}
async function intelShodanSearch(){try{show('intel-out',await api('/api/intel/shodan-search',
  {method:'POST',body:JSON.stringify({query:val('intel-query'),
  confirm:checked('intel-confirm')})}))}catch(e){fail('intel-out',e)}}
async function intelCensysHost(){try{show('intel-out',await api('/api/intel/censys-host',
  {method:'POST',body:JSON.stringify({ip:val('intel-ip'),
  confirm:checked('intel-confirm')})}))}catch(e){fail('intel-out',e)}}

function runPcap(){upload('/api/pcap','pcap-file','pcap-out',d=>{
  document.getElementById('pcap-out').innerHTML='<pre>'+esc(d.summary_markdown)+'</pre><pre>'+esc(JSON.stringify(d.pcap,null,2))+'</pre>'})}
function runReverse(){upload('/api/reverse','rev-file','rev-out',d=>show('rev-out',d))}
async function reverseTools(){try{show('rev-out',await api('/api/reverse/tools'))}catch(e){fail('rev-out',e)}}
async function runPwn(){try{const a=val('pwn-action');const body={action:a,arch:val('pwn-arch'),
  length:val('pwn-length'),offset:val('pwn-length'),value:val('pwn-value'),
  leak:val('pwn-value'),symbol:val('pwn-symbol'),hex:val('pwn-hex')};
  show('pwn-out',await api('/api/pwn',{method:'POST',body:JSON.stringify(body)}))}catch(e){fail('pwn-out',e)}}
async function runCrawler(){try{let auth=null;const h=val('cr-auth');
  if(h){const i=h.indexOf(':');auth={};auth[h.slice(0,i).trim()]=h.slice(i+1).trim()}
  show('crawler-out',await api('/api/crawler',{method:'POST',body:JSON.stringify({
  url:val('cr-url'),confirm:checked('cr-confirm'),depth:val('cr-depth'),
  pages:val('cr-pages'),auth_headers:auth})}))}catch(e){fail('crawler-out',e)}}
async function analyzeOpenapi(){try{show('api-doc-out',await api('/api/crawler/openapi',
  {method:'POST',body:JSON.stringify({document:val('api-doc')})}))}catch(e){fail('api-doc-out',e)}}
async function analyzeGraphql(){try{show('api-doc-out',await api('/api/crawler/graphql',
  {method:'POST',body:JSON.stringify({document:val('api-doc')})}))}catch(e){fail('api-doc-out',e)}}
async function graphqlQuery(){try{show('api-doc-out',await api('/api/crawler/graphql',
  {method:'POST',body:'{}'}))}catch(e){fail('api-doc-out',e)}}
async function runPassword(){try{show('pw-out',await api('/api/password',{method:'POST',
  body:JSON.stringify({action:val('pw-action'),password:val('pw-password'),
  words:val('pw-words'),limit:val('pw-count'),count:val('pw-count')})}));
  document.getElementById('pw-password').value=''}catch(e){fail('pw-out',e)}}
async function runCryptoExtra(){try{const a=val('ce-action');
  show('ce-out',await api('/api/crypto-extra',{method:'POST',body:JSON.stringify({
  action:a,outputs:val('ce-input'),states:val('ce-input'),samples:val('ce-input'),
  count:val('ce-count'),secret:val('ce-count')})}))}catch(e){fail('ce-out',e)}}
async function runCloud(){try{show('cloud-out',await api('/api/cloud-audit',{method:'POST',
  body:JSON.stringify({filename:val('cloud-name'),text:val('cloud-text')})}))}catch(e){fail('cloud-out',e)}}
function runIpa(){upload('/api/ipa','ipa-file','ipa-out',d=>{
  document.getElementById('ipa-out').innerHTML='<pre>'+esc(d.report_markdown)+'</pre><pre>'+esc(JSON.stringify(d.ipa,null,2))+'</pre>'})}
async function downloadReport(){try{let findings=null;
  if(val('rep-findings').trim())findings=JSON.parse(val('rep-findings'));
  const d=await api('/api/report',{method:'POST',body:JSON.stringify({
  challenge_id:val('rep-ch')||null,title:val('rep-title'),findings,redact:true})});
  const blob=new Blob([d.html],{type:'text/html'});const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download='phantom-report.html';a.click();
  URL.revokeObjectURL(a.href);
  document.getElementById('rep-out').innerHTML='<p class="ok">Report downloaded. Open it in a browser and print to PDF.</p>'}
 catch(e){fail('rep-out',e)}}
async function runSearch(){try{show('gs-out',await api('/api/search',{method:'POST',
  body:JSON.stringify({query:val('gs-q')})}))}catch(e){fail('gs-out',e)}}
async function exportBackup(){try{const d=await api('/api/backup/export',{method:'POST',
  body:JSON.stringify({passphrase:val('bk-pass')})});
  const bytes=Uint8Array.from(atob(d.backup_base64),c=>c.charCodeAt(0));
  const blob=new Blob([bytes],{type:'application/octet-stream'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download='djn-phantom-backup.bin';a.click();URL.revokeObjectURL(a.href);
  document.getElementById('bk-out').innerHTML='<p class="ok">Encrypted backup downloaded ('+d.size+' bytes).</p>'}
 catch(e){fail('bk-out',e)}}
async function importBackup(){try{const f=document.getElementById('bk-file').files[0];
  if(!f)throw new Error('Select a backup file first.');
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';
  for(let i=0;i<buf.length;i+=8192){bin+=String.fromCharCode.apply(null,buf.subarray(i,i+8192))}
  show('bk-out',await api('/api/backup/import',{method:'POST',body:JSON.stringify({
  data:btoa(bin),passphrase:val('bk-pass'),replace:checked('bk-replace')})}))}
 catch(e){fail('bk-out',e)}}
async function loadShortcuts(){try{const d=await api('/api/shortcuts');
  document.getElementById('bk-out').innerHTML='<table><tr><th>Shortcut</th><th>Action</th></tr>'+
  d.shortcuts.map(s=>'<tr><td><code>'+esc(s.keys||s.shortcut||'')+'</code></td><td>'+
  esc(s.action||s.description||'')+'</td></tr>').join('')+'</table>'}
 catch(e){fail('bk-out',e)}}
document.addEventListener('keydown',e=>{
  const tag=(e.target.tagName||'').toLowerCase();
  const editing=tag==='input'||tag==='textarea'||tag==='select';
  if((e.ctrlKey||e.metaKey)&&e.key==='/'){e.preventDefault();gotoTab('reportsearch');loadShortcuts()}
  if((e.ctrlKey||e.metaKey)&&e.shiftKey&&e.key.toLowerCase()==='f'){
    e.preventDefault();gotoTab('reportsearch');document.getElementById('gs-q').focus()}
  if(e.key==='/'&&!editing){e.preventDefault();gotoTab('reportsearch');
    document.getElementById('gs-q').focus()}
  if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){
    if(document.activeElement.id==='ch-note'){e.preventDefault();addNote()}
    else if(document.activeElement.id==='sn-body'){e.preventDefault();snippetAdd()}}
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'){
    if(document.activeElement.id==='ch-note'){e.preventDefault();addNote()}
    else if(document.activeElement.id==='sn-body'){e.preventDefault();snippetAdd()}}
  if(e.altKey&&!editing){
    const nav={c:'challenges',l:'challenges',r:'reportsearch',b:'reportsearch'};
    const dest=nav[e.key.toLowerCase()];
    if(dest){e.preventDefault();gotoTab(dest);
      if(e.key.toLowerCase()==='r')document.getElementById('rep-title').focus();
      if(e.key.toLowerCase()==='b')document.getElementById('bk-pass').focus()}}
  if(e.altKey&&/^[1-9]$/.test(e.key)&&!editing){
    const tabs=[...document.querySelectorAll('#tabs button')];
    const target=tabs[Number(e.key)-1];if(target){e.preventDefault();target.click()}}});
