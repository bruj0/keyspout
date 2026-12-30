const tabs = [...document.querySelectorAll('.tabs button')];
const examples = [
  ['openssl rand -hex 16 |\n  ksp secret set API_KEY','Stored in the local vault','Private','None','—','—'],
  ['ksp share API_KEY --with cursor \\\n  --for 1h --uses 1','Token ready for cursor','Active token','cursor','1 hour','1'],
  ['ksp run --token \\\n  ~/.keyspout/shares/API_KEY-cursor.ksp \\\n  -- sh -c \'test -n "$API_KEY" && echo Ready\'','Ready','Token spent','cursor','—','0']
];
tabs.forEach((tab,i)=>tab.onclick=()=>{
  tabs.forEach(t=>{t.classList.toggle('active',t===tab);t.setAttribute('aria-pressed',String(t===tab))});
  const [cmd,result,...fields]=examples[i];
  document.querySelector('#cmd').innerHTML='<b>❯</b> '+cmd+'\n\n<b>✓</b> '+result;
  ['state','who','ttl','uses'].forEach((id,j)=>document.getElementById(id).textContent=fields[j]);
});
tabs[1]?.click();
const input=document.querySelector('input');
if(input){
  const links=[...document.querySelectorAll('aside a')];
  const guides=[...document.querySelectorAll('.guide')];
  const sidebar=document.querySelector('aside');
  function filter(){
    const mode=document.querySelector('.chip.active').textContent.toLowerCase();
    const term=input.value.trim().toLowerCase();
    for(const a of links){
      const section=document.getElementById(a.hash.slice(1));
      const matches=(a.textContent+' '+section.textContent).toLowerCase().includes(term);
      a.hidden=!(mode==='all'||[mode,'both'].includes(a.dataset.mode))||!matches;
    }
    sidebar.querySelector('p').hidden=links.some(a=>!a.hidden);
    sidebar.querySelectorAll('section').forEach(group=>group.hidden=!group.querySelector('a:not([hidden])'));
  }
  input.oninput=filter;
  document.onkeydown=e=>{
    if(e.key==='/'&&document.activeElement!==input){
      e.preventDefault();
      sidebar.classList.add('open');
      input.focus();
    }
  };
  document.querySelectorAll('.chip').forEach(btn=>btn.onclick=()=>{
    document.querySelector('.chip.active').classList.remove('active');
    btn.classList.add('active');
    filter();
  });
  const toggle=document.createElement('button');
  toggle.className='toggle';
  toggle.onclick=()=>sidebar.classList.toggle('open');
  sidebar.prepend(toggle);
  // A deep link can point to a subsection inside a hidden guide.
  function showGuide(){
    const target=document.getElementById(location.hash.slice(1))||guides[0];
    const current=target.closest('.guide')||guides[0];
    guides.forEach(g=>g.hidden=g!==current);
    const selected=links.find(a=>a.hash==='#'+current.id);
    links.forEach(a=>a.classList.toggle('active',a===selected));
    toggle.textContent='☰  Guides   /   '+selected.textContent;
    sidebar.classList.remove('open');
    document.title=current.querySelector('h1').textContent+' · Keyspout Docs';
    if(current===guides[0]) sidebar.querySelector('div').scrollTop=0;
    else selected.scrollIntoView({block:'nearest'});
    if(target===current)window.scrollTo(0,0);
    else target.scrollIntoView();
  }
  window.onhashchange=showGuide;
  links.forEach(a=>a.onclick=()=>{if(location.hash===a.hash)showGuide()});
  showGuide();
  document.querySelectorAll('.block button').forEach(btn=>btn.onclick=async()=>{
    const pre=btn.closest('.block').querySelector('pre');
    try{await navigator.clipboard.writeText(pre.textContent);btn.textContent='Copied'}
    catch{window.getSelection().selectAllChildren(pre);btn.textContent='Press ⌘C'}
    setTimeout(()=>btn.textContent='Copy',2000);
  });
}
