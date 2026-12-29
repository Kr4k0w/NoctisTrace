'use strict';
const pt = {
 skip:'Ir para o conteúdo', navCapabilities:'Recursos', navWorkspace:'Interface', navValidation:'Validação', navInstall:'Instalação',
 releaseLabel:'v1.2.0 · Análise avançada de PE', heroTitle1:'Rastreie as evidências.', heroTitle2:'Investigue a ameaça.',
 heroDesc:'Análise estática de PE e triagem de malware nativas do Linux para threat hunters, analistas SOC e profissionais de DFIR. Inspecione binários Windows sem executá-los.',
 download:'Obter NoctisTrace', source:'Ver código-fonte', offline:'Núcleo offline',
 heroAlt:'Painel real do NoctisTrace v1.1.0 com amostra PE sintética, fingerprints e entropia das seções',
 heroCaption:'Captura real · Amostra sintética · v1.1.0', explore:'Explorar a interface ↓',
 fact1:'Binários nativos e gerenciados', fact2:'Desktop e automação', fact3:'Engines locais opcionais', fact4:'Exportação de evidências e relatórios',
 capEyebrow:'Recursos', capTitle:'Triagem orientada por evidências.', capDesc:'Do primeiro fingerprint à inspeção estrutural avançada, reúna as evidências em um fluxo local.',
 c1t:'Fingerprints de arquivos', c1d:'MD5, SHA-1, SHA-256, IMPHASH nativo, EXPHASH, fingerprints CLR e fuzzy hashing opcional.',
 c2t:'Estruturas PE e CLR', c2d:'Inspecione seções, imports, exports, recursos, TLS, certificados e metadados gerenciados, incluindo P/Invoke.',
 c3t:'Entropia e contexto de packing', c3d:'Correlacione entropia, seções executáveis e indicadores de packing, distinguindo observações inconclusivas.',
 tagEntropy:'Entropia', tagSections:'Mapa de seções',
 c4t:'Pistas para threat hunting', c4d:'Extraia candidatos a IOCs, aplique regras YARA locais confiáveis e examine candidatos ATT&CK sustentados por evidências.',
 c5t:'Inspeção de binários', c5d:'Inspecione registros Rich, checksums, layouts Authentihash suportados, relocações e disassembly limitado x86/x64.',
 c6t:'Comparação e relatórios', c6d:'Compare amostras, destaque fingerprints compartilhados, inspecione diferenças de bytes, analise diretórios e exporte resultados.',
 wEyebrow:'Interface desktop', wTitle:'Veja as evidências em contexto.', wDesc:'Capturas reais com amostras sintéticas. As imagens mostram a v1.1.0; a v1.2.0 acrescenta telas de análise avançada de PE.',
 tOverview:'Visão geral', tIndicators:'Indicadores', tComparison:'Comparação', tLight:'Tema claro', fullScreen:'Abrir em tamanho real ↗',
 rEyebrow:'Destaque da versão · v1.2.0', rTitle:'Vá além na análise do binário.', rDesc:'A análise avançada PE amplia o fluxo nativo e gerenciado com inspeção estrutural, conversão de endereços e utilidades de threat hunting.', rLink:'Ler notas da versão ↗',
 r1t:'Integridade e estrutura', r1d:'Registros Rich Header, checksum, Authentihash em layouts suportados, Load Config e relocações.',
 r2t:'Navegação somente leitura', r2d:'Disassembly limitado, conversão RVA/VA/offset, busca hexadecimal e comparação de bytes.',
 r3t:'Fluxo de hunting ampliado', r3d:'Mapeamento de candidatos ATT&CK, exportação JSON de IOCs e triagem limitada de diretórios.',
 vEyebrow:'Validação e metodologia', vTitle:'Resultados que você pode verificar.', vDesc:'O NoctisTrace separa fingerprints, cobertura e evidências heurísticas. Os detalhes e limites da validação estão documentados no repositório.',
 v1t:'Testes automatizados aprovados', v1d:'Execução local da v1.2.0: 150 aprovados, 7 ignorados e nenhuma falha. Engines opcionais e interface gráfica estavam indisponíveis.',
 v2t:'Expectativas de IMPHASH nativo', v2d:'Resultados esperados do corpus sintético atingidos sem engines opcionais; não constitui validação por três engines.',
 v3t:'Correspondências CLR no escopo', v3d:'Quatro referências sintéticas e uma real do PEStudio 9.61 corresponderam; 12 observações sintéticas externas seguem pendentes.',
 vTests:'Resultados de testes ↗', vHash:'Metodologia de IMPHASH ↗', vClr:'Validação CLR ↗',
 scopeTitle:'Escopo de análise', scopeDesc:'Achados estáticos são pistas investigativas, não veredictos de maliciosidade ou provas de execução. O NoctisTrace não executa, desempacota, descriptografa nem emula amostras. Use um laboratório isolado para arquivos não confiáveis. É um projeto independente, não um port oficial do PEStudio.',
 iEyebrow:'Primeiros passos', iTitle:'Execute o NoctisTrace no Linux.', iDesc:'Requer Python 3.10+. Tkinter é utilizado na interface gráfica; a CLI funciona sem ele. A análise principal é local.',
 i1t:'Instale os pré-requisitos', i1d:'Selecione sua distribuição Linux.', copy:'Copiar',
 i2t:'Baixe e instale', i2d:'Obtenha o repositório ou o arquivo de release, revise o instalador e execute-o como usuário comum (sem sudo).',
 i3t:'Analise uma amostra autorizada', i3d:'Abra a interface ou gere um relatório na CLI. Não é necessário executar a amostra.',
 docsTitle:'Documentação', docsDesc:'Explore comandos, layouts suportados e limites de interpretação.',
 docsInstall:'Instalação e início rápido', docsAdvanced:'Análise avançada de PE', docsImphash:'Auditoria de IMPHASH nativo', docsClr:'Validação de referência CLR', docsSecurity:'Política de segurança',
 docsNote:'YARA, LIEF, fuzzy fingerprints e Capstone são opcionais. O parser principal não exige instalação via pip.',
 ctaTitle:'Código aberto. Feito para defensores.', ctaDesc:'Explore o código, reporte problemas ou contribua com melhorias.', ctaGit:'Ver no GitHub', ctaIssues:'Reportar um problema ↗',
 footerDesc:'Análise estática nativa do Linux · Licença MIT', footerContribute:'Contribuir'
};
const english = {};
const initialAlt = {};
document.querySelectorAll('[data-i18n]').forEach(el => { english[el.dataset.i18n] = el.textContent; });
document.querySelectorAll('[data-i18n-alt]').forEach(el => { initialAlt[el.dataset.i18nAlt] = el.alt; });
const shots = {
 overview:{file:'noctistrace-dashboard-v1.1.png',en:['Sample overview','Review hashes, entropy, section layout and triage context at a glance.','Sample triage overview with fingerprints and entropy graph'],pt:['Visão geral da amostra','Revise hashes, entropia, mapa de seções e contexto de triagem em uma única tela.','Visão geral da triagem com fingerprints e gráfico de entropia']},
 indicators:{file:'noctistrace-indicators-v1.1.png',en:['Indicator analysis','Inspect individual static findings, severity labels and evidence details.','NoctisTrace indicators table with evidence details'],pt:['Análise de indicadores','Inspecione achados estáticos individuais, rótulos de severidade e detalhes das evidências.','Tabela de indicadores do NoctisTrace com detalhes das evidências']},
 comparison:{file:'noctistrace-comparison-v1.1.png',en:['Sample comparison','Compare extracted evidence and fingerprints side by side without equating similarity to attribution.','NoctisTrace side-by-side sample comparison'],pt:['Comparação de amostras','Compare evidências extraídas e fingerprints lado a lado, sem confundir similaridade com atribuição.','Comparação lado a lado de amostras no NoctisTrace']},
 light:{file:'noctistrace-dashboard-light-v1.1.png',en:['Light theme','Use the same triage workspace with an alternative color palette.','NoctisTrace overview in the light theme'],pt:['Tema claro','Use a mesma interface de triagem com uma paleta de cores alternativa.','Visão geral do NoctisTrace no tema claro']}
};
const distro = {
 fedora:'sudo dnf install python3 python3-tkinter',
 debian:'sudo apt install python3 python3-tk',
 arch:'sudo pacman -S python tk'
};
let language = 'en';
let shot = 'overview';
function showShot(key) {
 if (!shots[key]) return;
 shot = key;
 const data = shots[key];
 const labels = language === 'pt-BR' ? data.pt : data.en;
 const image = document.getElementById('workspace-img');
 image.src = 'assets/' + data.file;
 image.alt = labels[2];
 document.getElementById('shot-title').textContent = labels[0];
 document.getElementById('shot-desc').textContent = labels[1];
 document.getElementById('shot-open').href = 'assets/' + data.file;
 document.getElementById('screenshot-panel').setAttribute('aria-labelledby','tab-' + key);
 document.querySelectorAll('[data-shot]').forEach(b => { const active=b.dataset.shot===key; b.setAttribute('aria-selected', String(active));b.tabIndex=active?0:-1; });
}
function setLanguage(lang) {
 language = lang === 'pt-BR' ? 'pt-BR' : 'en';
 document.documentElement.lang = language;
 document.title = language === 'pt-BR' ? 'NoctisTrace — Análise estática de PE para Linux' : 'NoctisTrace — Static PE analysis for Linux';
 document.querySelectorAll('[data-i18n]').forEach(el => { const k=el.dataset.i18n;el.textContent=(language==='pt-BR'?pt[k]:english[k])||english[k]; });
 document.querySelectorAll('[data-i18n-alt]').forEach(el => { const k=el.dataset.i18nAlt;el.alt=(language==='pt-BR'?pt[k]:initialAlt[k])||initialAlt[k]; });
 document.querySelectorAll('[data-language]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.language===language)));
 document.querySelector('.menu-toggle').setAttribute('aria-label',language==='pt-BR'?'Abrir ou fechar navegação':'Toggle navigation');
 document.querySelector('#site-nav').setAttribute('aria-label',language==='pt-BR'?'Navegação principal':'Main navigation');
 document.querySelector('.workspace-tabs').setAttribute('aria-label',language==='pt-BR'?'Capturas da aplicação':'Application screenshots');
 document.querySelector('.distro-tabs').setAttribute('aria-label',language==='pt-BR'?'Distribuição Linux':'Linux distribution');
 showShot(shot);
 try { localStorage.setItem('noctistrace-language',language); } catch (_) {}
}
try { const saved=localStorage.getItem('noctistrace-language'); if(saved==='pt-BR')setLanguage(saved); } catch (_) {}
document.querySelectorAll('[data-language]').forEach(b=>b.addEventListener('click',()=>setLanguage(b.dataset.language)));
document.querySelectorAll('[data-shot]').forEach(b=>{
 b.addEventListener('click',()=>showShot(b.dataset.shot));
 b.addEventListener('keydown',e=>{
  const tabs=[...document.querySelectorAll('[data-shot]')],i=tabs.indexOf(b);
  let next;
  if(e.key==='ArrowRight')next=(i+1)%tabs.length;
  else if(e.key==='ArrowLeft')next=(i+tabs.length-1)%tabs.length;
  else if(e.key==='Home')next=0;
  else if(e.key==='End')next=tabs.length-1;
  else return;
  e.preventDefault();showShot(tabs[next].dataset.shot);tabs[next].focus();
 });
});
document.querySelectorAll('[data-distro]').forEach(b=>b.addEventListener('click',()=>{
 document.getElementById('distro-code').textContent=distro[b.dataset.distro];
 document.querySelectorAll('[data-distro]').forEach(el=>el.setAttribute('aria-pressed',String(el===b)));
}));
async function copyText(value) {
 if(navigator.clipboard && window.isSecureContext) { try { await navigator.clipboard.writeText(value);return true; } catch (_) {} }
 const field=document.createElement('textarea');field.value=value;field.style.position='fixed';field.style.left='-9999px';document.body.append(field);field.select();let copied=false;
 try { copied=document.execCommand('copy'); } catch (_) {}
 field.remove();return copied;
}
document.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click',async ()=>{
 const value=document.getElementById(b.dataset.copy).textContent;
 const ok=await copyText(value);
 const status=language==='pt-BR'?(ok?'Copiado!':'Selecione o código'):(ok?'Copied!':'Select code');
 b.textContent=status;document.getElementById('copy-status').textContent=status;
 setTimeout(()=>{b.textContent=language==='pt-BR'?'Copiar':'Copy';},1800);
}));
const toggle=document.querySelector('.menu-toggle'), nav=document.getElementById('site-nav');
function closeMenu(){nav.classList.remove('open');toggle.setAttribute('aria-expanded','false');}
toggle.addEventListener('click',()=>{const isOpen=nav.classList.toggle('open');toggle.setAttribute('aria-expanded',String(isOpen));});
nav.querySelectorAll('a').forEach(a=>a.addEventListener('click',closeMenu));
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeMenu();});
window.addEventListener('resize',()=>{if(window.innerWidth>680)closeMenu();});
