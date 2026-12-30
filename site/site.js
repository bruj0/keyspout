const tabs = [...document.querySelectorAll('.tabs button')];
const examples = [
  ['openssl rand -hex 16 |\n  ksp secret set API_KEY','Stored in the local vault','Private','None','—','—'],
  ['ksp share API_KEY --with cursor \\\n  --for 1h --uses 1','Token ready for cursor','Active token','cursor','1 hour','1'],
  ['ksp run --token \\\n  ~/.keyspout/shares/API_KEY-cursor.ksp \\\n  -- sh -c \'test -n "$API_KEY" && echo Ready\'','Ready','Token spent','cursor','—','0']
];
tabs.forEach((tab,i)=>tab.onclick=()=>{
  tabs.forEach(t=>{t.classList.toggle('active',t===tab);t.setAttribute('aria-pressed',String(t===tab))});
  const [cmd,result,...fields]=examples[i];
  const prompt=document.createElement('b');
  prompt.textContent='❯ ';
  const success=document.createElement('b');
  success.textContent='✓ ';
  document.querySelector('#cmd').replaceChildren(prompt,cmd+'\n\n',success,result);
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
  input.addEventListener('keydown',event=>{
    if(event.key==='Enter')links.find(link=>!link.hidden)?.click();
  });
  document.onkeydown=e=>{
    if(e.key==='/'&&document.activeElement!==input){
      e.preventDefault();
      sidebar.classList.add('open');
      toggle.setAttribute('aria-expanded','true');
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
  toggle.setAttribute('aria-expanded','false');
  toggle.onclick=()=>toggle.setAttribute('aria-expanded',String(sidebar.classList.toggle('open')));
  sidebar.prepend(toggle);
  // A deep link can point to a subsection inside a hidden guide.
  function showGuide(){
    const target=document.getElementById(location.hash.slice(1))||guides[0];
    const current=target.closest('.guide')||guides[0];
    current.querySelectorAll('details').forEach(panel=>{
      if(panel.contains(target)) panel.open=true;
    });
    guides.forEach(g=>g.hidden=g!==current);
    const selected=links.find(a=>a.hash==='#'+current.id);
    // A cross-role link can lead outside the active filter.
    if(selected.hidden){
      input.value='';
      document.querySelector('.chip').click();
    }
    for (const link of links) link.removeAttribute('aria-current');
    selected.setAttribute('aria-current','page');
    links.forEach(a=>a.classList.toggle('active',a===selected));
    toggle.textContent='☰  Guides   /   '+selected.textContent;
    sidebar.classList.remove('open');
    toggle.setAttribute('aria-expanded','false');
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

// Keep the full-size link and accessible description in sync with the selected capture.
const desktopViews = document.querySelectorAll('[data-photo]');
const descriptions = {
  desktop: 'Keyspout Operator in front of Keyspout Vault on the same Mac desktop',
  request: 'Operator signs a request for one use within an hour',
  review: 'Vault asks the owner to confirm a request before issuing a token'
};
for (const view of desktopViews) {
  view.onclick = () => {
    const link = document.querySelector('.macZoom');
    const capture = link.querySelector('img');
    for (const choice of desktopViews) choice.setAttribute('aria-pressed', String(choice === view));
    link.href = capture.src = 'desktop/' + view.dataset.photo + '.png';
    capture.alt = descriptions[view.dataset.photo];
  };
}
