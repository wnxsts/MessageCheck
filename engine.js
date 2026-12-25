/* Local, deterministic message analysis. No network calls or storage. */
(function(root){
'use strict';
const labels={
 card:['Payment card','Номер карты','Карта нөмірі'],iin:['12-digit ID / IIN','ИИН / 12-значный ID','ЖСН / 12 таңбалы ID'],phone:['Phone number','Номер телефона','Телефон нөмірі'],email:['Email','Электронная почта','Электрондық пошта'],otp:['PIN / verification code','PIN / код подтверждения','PIN / растау коды'],iban:['IBAN / account','IBAN / банковский счёт','IBAN / банк шоты'],privateLink:['Private URL details','Личные данные в ссылке','Сілтемедегі жеке деректер'],manual:['Manually hidden','Скрыто вручную','Қолмен жасырылған']
};
const tags={card:'CARD',iin:'ID',phone:'PHONE',email:'EMAIL',otp:'CODE',iban:'ACCOUNT',privateLink:'PRIVATE_URL',manual:'HIDDEN'};
const signals=[
 {id:'credentials',p:5,t:['Requests a code, password or banking details','Запрашивают код, пароль или банковские данные','Код, құпиясөз немесе банк деректерін сұрайды'],re:/(?:сообщ[иі]|назов|пришл|отправ|введ|скаж|скинь|сбрось|предостав|send|share|enter|tell|provide|submit|give|бөліс|жібер|енгіз|айт|хабарла).{0,75}(?:код|парол|пин|cvv|cvc|otp|password|\bpin\b|\bcode\b|данные карт|номер карт|card (?:number|details)|құпиясөз|карта(?:ның)? нөмір|\[(?:CODE|CARD)\])|(?:код|құпиясөз|картаның нөмірі|password|verification code).{0,35}(?:айт|енгіз|жібер|хабарла|сообщите|пришлите|send it|share it)/iu},
 {id:'access',p:5,t:['Requests remote access or screen sharing','Запрашивают удалённый доступ или показ экрана','Қашықтан кіруді немесе экран көрсетуді сұрайды'],re:/anydesk|rustdesk|teamviewer|удал[её]нн.{0,12}доступ|демонстраци[юя] экрана|share your screen|remote access|экранды көрсет|қашықтан кіру/iu},
 {id:'safeaccount',p:5,t:['Asks you to move money to a “safe” account','Предлагают перевести деньги на «безопасный» счёт','Ақшаны «қауіпсіз» шотқа аударуды сұрайды'],re:/безопасн\S*\s+сч[её]т|safe (?:bank )?account|қауіпсіз шот/iu},
 {id:'threat',p:3,t:['Threatens account or card suspension','Угрожают блокировкой карты или аккаунта','Карта не аккаунт бұғатталатынын ескертеді'],re:/заблокир|блокиров|приостанов|бұғат|блоктал|blocked|suspended|locked|закроем сч[её]т|account closure/iu},
 {id:'urgency',p:2,t:['Pressures you to act quickly','Торопят с решением','Жедел әрекет етуге мәжбүрлейді'],re:/срочн|немедлен|прямо сейчас|последний шанс|в течение\s+\d+\s+минут|дереу|шұғыл|тез арада|urgent|immediately|right away|act now|last chance|within\s+\d+\s+minutes/iu},
 {id:'money',p:2,t:['Requests payment or a money transfer','Просят оплатить или перевести деньги','Төлем не ақша аударуды сұрайды'],re:/оплат(?:и|ите|ить|а)|перевед|перевести|комисси|перешли деньги|төле|аударыңыз|ақша аудар|\bpay\b|transfer money|payment required|send money|\bfee\b/iu},
 {id:'prize',p:2,t:['Promises a prize or unusual reward','Обещают выигрыш или необычную награду','Жүлде немесе ерекше сыйақы ұсынады'],re:/выигра|победител|приз\b|подарок за|ұтып|жүлде|\bwon\b|\bprize\b|lottery|free reward/iu},
 {id:'verify',p:2,t:['Asks you to verify or recover an account','Просят подтвердить или восстановить аккаунт','Аккаунтты растауды немесе қалпына келтіруді сұрайды'],re:/подтвердите|подтвердить|аккаунт.{0,12}восстанов|проверьте аккаунт|растаңыз|аккаунтыңызды раста|verify your|confirm your|unlock your|авторизуйтесь|recover your account/iu},
 {id:'link',p:1,t:['Contains a link or asks you to follow one','Содержит ссылку или просит перейти по ней','Сілтеме бар немесе оған өтуді сұрайды'],re:/по ссылке|сілтеме|tap here|click here|follow the link|перейдите на/iu},
 {id:'register',p:3,t:['Requests an upfront loan or job fee','Просят предоплату за кредит или работу','Несие немесе жұмыс үшін алдын ала төлем сұрайды'],re:/(?:кредит|за[её]м|работ[ауы]|ваканси|loan|job|несие|жұмыс).{0,70}(?:предоплат|комисси|залог|upfront fee|deposit|алдын ала төлем)/iu},
 {id:'paylink',p:2,t:['Combines a payment request with a link','Просьба об оплате сопровождается ссылкой','Төлем сұрауы сілтемемен бірге берілген'],re:/$a/},
 {id:'riskyurl',p:3,t:['A link has suspicious structural features','У ссылки есть подозрительные особенности','Сілтемеде күмәнді белгілер бар'],re:/$a/}
];
function matchRanges(text,re,type,group=0){let result=[];for(const m of text.matchAll(re)){if(!m[group])continue;let start=m.index+(group?m[0].lastIndexOf(m[group]):0);result.push({start,end:start+m[group].length,type});}return result}
function urlRanges(text){const re=/(?:https?:\/\/|www\.)[^\s<>"'\[\]{}]+|(?<![@\p{L}\p{N}._-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+(?:kz|қаз|ru|рф|com|net|org|xyz|click|info|top|io|me|cc|site|online|app|bank|link|shop|pro|biz|example|co|uk|ly|gl|ai|dev|live|vip|icu|pw|cn|tk|gg)(?=$|[^\p{L}\p{N}-])(?:\/[^\s<>"'\[\]{}]*)?/giu;return [...text.matchAll(re)].map(m=>{let value=m[0].replace(/[).,;!?]+$/g,'');return{start:m.index,end:m.index+value.length,value}})}
function findSensitive(text){
 let found=[];
 const add=(re,type,group)=>found.push(...matchRanges(text,re,type,group));
 add(/\bKZ\s?\d{2}(?:[ -]?[A-Z0-9]{4}){4}\b/gi,'iban');
 add(/\b(?:DE|GB|FR|IT|ES|NL|BE|CH|AT|PL|TR|AE|SA|UA|GE|KG|UZ|LT|LV|EE|NO|SE|FI|DK|IE|PT|LU|CZ|SK|RO|HU|BG|GR|CY|MT|HR|RS|IS|IL|QA|KW|BH|JO|PK)\d{2}[A-Z0-9]{11,30}\b/gi,'iban');
 add(/[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}/gu,'email');
 // URLs may include tokens, credentials or personal identifiers. Hide userinfo and query/fragment, but preserve the host for structural evaluation.
 for(const u of urlRanges(text)){let v=u.value;let auth=v.match(/^(?:https?:\/\/)?([^\/@\s]+@)/i);if(auth){let x=u.start+v.indexOf(auth[1]);found.push({start:x,end:x+auth[1].length-1,type:'privateLink'})}let q=v.search(/[?#]/);if(q>=0&&q+1<v.length)found.push({start:u.start+q+1,end:u.end,type:'privateLink'});}
 add(/(?<!\d)(?:\d[ –-]?){12,18}\d(?![ –-]?\d)/g,'card');
 add(/(?<!\d)\d{12}(?!\d)/g,'iin');
 add(/(?<![\d+])(?:\+7|8|7)[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}(?!\d)/g,'phone');
 add(/(?<![\d+])\+(?:\d[ ()-]?){9,14}\d(?!\d)/g,'phone');
 add(/(?:\b(?:otp|pin|cvv|cvc|passcode|verification code|security code|confirmation code)\b|код(?:\s+(?:подтверждения|из sms|из смс|безопасности|доступа))?|пин(?:-код)?|растау коды|құпия код|қауіпсіздік коды)\s*(?:[:=]|[-–—]|is|это|—)?\s*(\d{3,8})(?!\d)/giu,'otp',1);
 add(/(?<!\d)(\d{3,8})\s*(?:[-–—:]\s*)?(?:is your (?:verification |security )?code|—?\s*ваш код|растау кодыңыз|сіздің кодыңыз)/giu,'otp',1);
 // Prefer full matches (e.g. phone instead of substring in a card). Do not count repeated overlap twice.
 // Card candidates that look exactly like formatted phones are excluded from card category.
 found=found.filter(x=>x.type!=='card'||!found.some(y=>y.type==='phone'&&y.start===x.start&&y.end===x.end));
 const priority={iban:0,email:1,privateLink:2,phone:3,card:4,iin:5,otp:6};
 found.sort((a,b)=>a.start-b.start||b.end-a.end||priority[a.type]-priority[b.type]);
 return found.filter((x,i)=>!found.slice(0,i).some(y=>y.start<=x.start&&y.end>=x.end));
}
function redact(text,auto,active,manual){
 let ranges=(auto?findSensitive(text).filter(x=>active[x.type]!==false):[]).concat(manual||[]).filter(x=>x.start>=0&&x.end<=text.length&&x.start<x.end);
 ranges.sort((a,b)=>a.start-b.start||b.end-a.end);
 const merged=[];for(const r of ranges){const last=merged.at(-1);if(last&&last.end>r.start){last.end=Math.max(last.end,r.end);if(r.type==='manual')last.type='manual'}else merged.push({...r})}
 const parts=[];let pos=0;for(const r of merged){if(r.start>pos)parts.push({text:text.slice(pos,r.start),masked:false});parts.push({text:'['+tags[r.type]+']',masked:true,type:r.type});pos=r.end}if(pos<text.length)parts.push({text:text.slice(pos),masked:false});
 return {parts,text:parts.map(p=>p.text).join(''),count:merged.length,types:[...new Set(merged.map(r=>r.type))]};
}
function assessLinks(text){const short=new Set(['bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','rebrand.ly','goo.gl','ow.ly','rb.gy','shorturl.at','clck.ru','lnkd.in']);let out=[];for(const m of urlRanges(text)){let val=m.value;let url;try{url=new URL(/^https?:\/\//i.test(val)?val:'https://'+val)}catch{continue}let host=url.hostname.toLowerCase();let flags=[];if(/^http:\/\//i.test(val))flags.push('http');if(short.has(host))flags.push('short');if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)||host.startsWith('['))flags.push('ip');if(host.includes('xn--'))flags.push('punycode');if(url.username||url.password||val.includes('@'))flags.push('userinfo');if(host.split('.').length>4||host.length>55)flags.push('complex');if(/(?:^|[.-])(?:kaspi|halyk|bcc|bank|kazpost|post|delivery|parcel|paypal|visa|mastercard)[-.].*(?:help|login|secure|support|verify|pay|check|refund)|(?:login|secure|verify|pay|support)[-.].*(?:kaspi|halyk|bcc|bank|kazpost|paypal)/i.test(host))flags.push('lookalike');out.push({host,flags});}
 return out.filter((x,i)=>out.findIndex(y=>y.host===x.host&&y.flags.join()===x.flags.join())===i);
}
function analyze(text){
 let normalized=text.normalize('NFKC').replace(/[\u200b-\u200f\ufeff]/g,'').toLowerCase();let links=assessLinks(normalized);let matches=signals.filter(s=>s.re.test(normalized)||s.id==='link'&&links.length||s.id==='riskyurl'&&links.some(l=>l.flags.length)||s.id==='paylink'&&links.length&&signals.find(x=>x.id==='money').re.test(normalized));
 let score=matches.reduce((sum,s)=>sum+s.p,0);let risk=score>=5?'high':score>=1?'medium':'low';
 return {risk,score:Math.min(score,12),signals:matches.map(s=>s.id),links};
}
const engine={labels,tags,signals,findSensitive,redact,analyze,assessLinks,urlRanges};
if(typeof module!=='undefined')module.exports=engine;else root.MC=engine;
})(typeof globalThis!=='undefined'?globalThis:this);
