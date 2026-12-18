"use strict";
/* JobShield India — explainable, rule-based fake-job risk engine.
   No ML claims: every point of the score comes from a named signal below. */

const FREE_EMAIL_DOMAINS = ["gmail.com","yahoo.com","yahoo.in","hotmail.com","outlook.com","rediffmail.com","protonmail.com","icloud.com","aol.com","mail.com"];

const SIGNALS = [
  { id:"fee", weight:30, type:"risk",
    title:{en:"Money demanded from the candidate", hi:"उम्मीदवार से पैसे मांगे गए"},
    why:{en:"Legitimate employers do not charge registration, training, security-deposit or 'processing' fees to hire you. This is the single most common fresher job scam in India.",
         hi:"असली कंपनियां नौकरी देने के लिए रजिस्ट्रेशन, ट्रेनिंग या सिक्योरिटी डिपॉजिट नहीं मांगतीं। यह भारत में फ्रेशर्स के साथ सबसे आम धोखाधड़ी है।"},
    verify:{en:"Refuse to pay. Ask for the demand in writing from a company-domain email — scammers almost never provide it.",
            hi:"पैसे देने से मना करें। कंपनी के आधिकारिक ईमेल से लिखित में मांगने को कहें — ठग ऐसा लगभग कभी नहीं करते।"},
    test:(t)=>/\b(registration fee|security deposit|training fee|training charge|processing fee|refundable deposit|pay (rs\.?|₹|inr)?\s?\d|deposit of|fee of (rs\.?|₹)|charges? (of|is) (rs\.?|₹)|payable|upi|gpay|phonepe|paytm)\b/i.test(t) },
  { id:"sensitive", weight:25, type:"risk",
    title:{en:"Asks for bank / Aadhaar / OTP details", hi:"बैंक / आधार / OTP की जानकारी मांगी गई"},
    why:{en:"No genuine recruiter needs your OTP, PIN, full bank details or Aadhaar before a verified offer. These are used for identity theft and emptying accounts.",
         hi:"कोई असली रिक्रूटर ऑफर से पहले OTP, PIN, बैंक विवरण या आधार नहीं मांगता। इनका इस्तेमाल पहचान चोरी और खाता खाली करने में होता है।"},
    verify:{en:"Never share OTP/PIN with anyone. Share documents only after verifying the company through its official website.",
            hi:"OTP/PIN किसी के साथ साझा न करें। दस्तावेज़ केवल कंपनी की आधिकारिक वेबसाइट से सत्यापन के बाद दें।"},
    test:(t)=>/\b(otp|pin number|atm|cvv|aadhaar|aadhar|pan card (photo|copy|number)|bank account (number|details)|account number and ifsc|net ?banking)\b/i.test(t) },
  { id:"guaranteed", weight:18, type:"risk",
    title:{en:"'Guaranteed job / 100% placement' claim", hi:"'गारंटीड नौकरी / 100% प्लेसमेंट' का दावा"},
    why:{en:"Real hiring depends on interviews and performance. Guarantees are a sales tactic used to extract fees from desperate freshers.",
         hi:"असली भर्ती इंटरव्यू और प्रदर्शन पर निर्भर करती है। गारंटी के दावे फ्रेशर्स से पैसे निकालने की चाल होते हैं।"},
    verify:{en:"Ask who the employer is, the exact role, and why no interview is needed. Vague answers = walk away.",
            hi:"पूछें कि नियोक्ता कौन है, भूमिका क्या है और इंटरव्यू क्यों नहीं है। अस्पष्ट जवाब मिले तो दूर रहें।"},
    test:(t)=>/\b(100% (job|placement|guarantee)|guaranteed (job|placement|income|salary)|job guarantee|confirm(ed)? (job|selection) without|direct joining|no interview (needed|required)?|without (any )?interview)\b/i.test(t) },
  { id:"noInterview", weight:14, type:"risk",
    title:{en:"Selection without any real interview", hi:"बिना असली इंटरव्यू के चयन"},
    why:{en:"Companies interview before hiring, even for internships. 'Direct selection' after a form or a 2-minute call usually precedes a fee demand.",
         hi:"कंपनियां इंटर्नशिप के लिए भी इंटरव्यू लेती हैं। फॉर्म या 2-मिनट कॉल के बाद 'डायरेक्ट सिलेक्शन' के बाद अक्सर पैसे मांगे जाते हैं।"},
    verify:{en:"Insist on a proper interview with a named interviewer on a company channel.",
            hi:"कंपनी के आधिकारिक चैनल पर नामित इंटरव्यूअर के साथ उचित इंटरव्यू की मांग करें।"},
    test:(t)=>/\b(selected|shortlisted|congratulations.{0,40}selected|you (are|have been) selected|offer letter attached|joining letter)\b/i.test(t) && !/\b(interview|assessment|technical round|hr round|aptitude test)\b/i.test(t) },
  { id:"chatOnly", weight:12, type:"risk",
    title:{en:"WhatsApp / Telegram-only contact", hi:"केवल WhatsApp / Telegram पर संपर्क"},
    why:{en:"Scammers prefer chat apps because numbers are disposable and hard to trace. Real recruiters use company email and LinkedIn.",
         hi:"ठग चैट ऐप पसंद करते हैं क्योंकि नंबर आसानी से बदले जा सकते हैं। असली रिक्रूटर कंपनी ईमेल और LinkedIn इस्तेमाल करते हैं।"},
    verify:{en:"Ask them to email you from the company domain and share the official careers-page link.",
            hi:"उनसे कंपनी डोमेन से ईमेल करने और आधिकारिक करियर पेज का लिंक भेजने को कहें।"},
    test:(t,c)=>c.channel==="whatsapp"||c.channel==="telegram"||/\b(whatsapp|telegram) (me|only|number|par|pe)\b/i.test(t) },
  { id:"freeEmail", weight:12, type:"risk",
    title:{en:"Recruiter uses a free email domain", hi:"रिक्रूटर मुफ़्त ईमेल डोमेन इस्तेमाल कर रहा है"},
    why:{en:"Anyone can create a Gmail/Yahoo address with a company-like name in minutes. Company recruiters write from the company domain.",
         hi:"कोई भी मिनटों में कंपनी जैसा Gmail/Yahoo पता बना सकता है। कंपनी के रिक्रूटर कंपनी डोमेन से लिखते हैं।"},
    verify:{en:"Check the sender domain character by character and compare it with the company's real website domain.",
            hi:"भेजने वाले का डोमेन अक्षर-दर-अक्षर जांचें और कंपनी की असली वेबसाइट से मिलाएं।"},
    test:(t,c)=>{ const e=(c.email||"").toLowerCase(); const m=t.toLowerCase().match(/[\w.+-]+@([\w-]+\.[\w.]+)/);
      const d=e.includes("@")?e.split("@")[1]:(m?m[1]:null); return !!d && FREE_EMAIL_DOMAINS.includes(d); } },
  { id:"salary", weight:15, type:"risk",
    title:{en:"Salary unrealistic for a fresher role", hi:"फ्रेशर भूमिका के लिए अवास्तविक वेतन"},
    why:{en:"Very high pay for simple/no-experience work is bait. Entry-level front-end roles in India typically start far below these figures.",
         hi:"आसान/बिना अनुभव वाले काम के लिए बहुत अधिक वेतन लालच होता है। भारत में एंट्री-लेवल भूमिकाएं आमतौर पर इससे कहीं कम से शुरू होती हैं।"},
    verify:{en:"Compare the offer with the same role on the company's careers page and sites like AmbitionBox/Glassdoor.",
            hi:"ऑफर की तुलना कंपनी के करियर पेज और AmbitionBox/Glassdoor पर उसी भूमिका से करें।"},
    test:(t,c)=>{ const s=Number(c.salary)||0; if(s>=80000) return true;
      const m=t.replace(/,/g,"").match(/(?:₹|rs\.?|inr)\s?(\d{5,6})\s*(?:\/|per\s*)?(?:month|mahina|pm)/i);
      return !!(m && Number(m[1])>=80000); } },
  { id:"urgency", weight:10, type:"risk",
    title:{en:"Urgency / pressure tactics", hi:"जल्दी / दबाव की चाल"},
    why:{en:"'Pay today, only 2 seats left' pressure stops you from verifying. Genuine offers give you time to read and decide.",
         hi:"'आज ही पैसे दें, केवल 2 सीट बची हैं' जैसा दबाव सत्यापन रोकता है। असली ऑफर सोचने का समय देते हैं।"},
    verify:{en:"Take 24 hours. A real opportunity survives a day of checking; a scam usually does not.",
            hi:"24 घंटे लें। असली अवसर एक दिन की जांच के बाद भी रहता है; धोखाधड़ी आमतौर पर नहीं।"},
    test:(t)=>/\b(urgent(ly)? (hiring|required|joining)|limited seats|only \d+ (seats|vacancies|slots) left|offer expires|today only|last chance|immediate(ly)? (joining|payment|pay)|hurry|jaldi|turant)\b/i.test(t) },
  { id:"missingCompany", weight:8, type:"risk",
    title:{en:"Company identity is missing or vague", hi:"कंपनी की पहचान गायब या अस्पष्ट है"},
    why:{en:"If you cannot find the company's legal name, website and office address, you cannot verify anything else they claim.",
         hi:"यदि कंपनी का कानूनी नाम, वेबसाइट और कार्यालय का पता नहीं मिलता, तो उनके किसी दावे का सत्यापन नहीं हो सकता।"},
    verify:{en:"Search the company name + 'scam'/'reviews', and check its LinkedIn page age and employee count.",
            hi:"कंपनी का नाम + 'scam'/'reviews' खोजें, और उसके LinkedIn पेज की उम्र व कर्मचारी संख्या देखें।"},
    test:(t,c)=>!(c.company&&c.company.trim()) && !/\b(pvt\.? ?ltd|private limited|technologies|solutions|labs|systems|infotech|software)\b/i.test(t) },
  { id:"easyMoney", weight:10, type:"risk",
    title:{en:"'Easy money / work from home, no skills' framing", hi:"'आसान पैसा / घर से काम, कोई स्किल नहीं' जैसा लालच"},
    why:{en:"Task-based and data-entry scams use easy-money framing, then ask for deposits to 'unlock' earnings.",
         hi:"टास्क-आधारित और डेटा-एंट्री धोखाधड़ी आसान पैसे का लालच देकर कमाई 'अनलॉक' करने के लिए डिपॉजिट मांगती है।"},
    verify:{en:"Ask for a written job description, manager name and company registration details before doing any task.",
            hi:"कोई टास्क करने से पहले लिखित जॉब विवरण, मैनेजर का नाम और कंपनी पंजीकरण विवरण मांगें।"},
    test:(t)=>/\b(easy money|earn (rs\.?|₹)?\s?\d+.*(per day|daily|ghar baithe)|work from home.{0,30}(no experience|no skills|anyone can)|data entry.{0,30}(earn|income)|part ?time.{0,30}earn)\b/i.test(t) },
  { id:"shouting", weight:5, type:"risk",
    title:{en:"Excessive caps / exclamation / poor formatting", hi:"अत्यधिक कैप्स / विस्मयादिबोधक / खराब प्रारूप"},
    why:{en:"Professional HR communication is measured. Shouting text and sloppy formatting correlate with bulk scam messages.",
         hi:"पेशेवर HR संचार संतुलित होता है। चिल्लाती हुई भाषा और खराब प्रारूप थोक धोखाधड़ी संदेशों में आम है।"},
    verify:{en:"Compare the writing with the company's official posts and website tone.",
            hi:"लिखावट की तुलना कंपनी की आधिकारिक पोस्ट और वेबसाइट की शैली से करें।"},
    test:(t)=>{ const caps=(t.match(/\b[A-Z]{4,}\b/g)||[]).length; const bang=(t.match(/!/g)||[]).length; return caps>=4||bang>=4; } },
  /* ---- positive trust signals (negative weight) ---- */
  { id:"companyEmail", weight:-15, type:"trust",
    title:{en:"Recruiter email is on a company domain", hi:"रिक्रूटर ईमेल कंपनी डोमेन पर है"},
    why:{en:"A matching company-domain email is harder to fake and ties the sender to the organisation.",
         hi:"मेल खाता कंपनी-डोमेन ईमेल नकली बनाना कठिन है और भेजने वाले को संगठन से जोड़ता है।"},
    verify:{en:"Still confirm the domain exactly matches the official website (watch for look-alike spellings).",
            hi:"फिर भी जांचें कि डोमेन आधिकारिक वेबसाइट से बिल्कुल मेल खाता है (मिलती-जुलती स्पेलिंग से सावधान रहें)।"},
    test:(t,c)=>{ const e=(c.email||"").toLowerCase(); if(!e.includes("@")) return false;
      const d=e.split("@")[1]; return !!d && !FREE_EMAIL_DOMAINS.includes(d); } },
  { id:"process", weight:-12, type:"trust",
    title:{en:"Structured interview process described", hi:"संरचित इंटरव्यू प्रक्रिया बताई गई है"},
    why:{en:"Named rounds (aptitude, technical, HR) with timelines are how real hiring works.",
         hi:"समयरेखा के साथ नामित राउंड (एप्टीट्यूड, तकनीकी, HR) असली भर्ती की पहचान हैं।"},
    verify:{en:"Confirm the process on the official careers page or with the recruiter on LinkedIn.",
            hi:"प्रक्रिया की पुष्टि आधिकारिक करियर पेज या LinkedIn पर रिक्रूटर से करें।"},
    test:(t)=>/\b(technical (round|interview)|hr round|aptitude test|assessment|interview process|rounds? of interview|machine test|coding (test|round))\b/i.test(t) },
  { id:"official", weight:-10, type:"trust",
    title:{en:"Points to official careers page / website", hi:"आधिकारिक करियर पेज / वेबसाइट का उल्लेख"},
    why:{en:"Scammers avoid sending you to the real company's site, where their fake role will not exist.",
         hi:"ठग आपको असली कंपनी की साइट पर नहीं भेजते, क्योंकि वहां उनकी नकली भूमिका नहीं मिलेगी।"},
    verify:{en:"Open the careers page yourself by typing the domain — never only via their link.",
            hi:"करियर पेज खुद डोमेन टाइप करके खोलें — केवल उनके लिंक से नहीं।"},
    test:(t)=>/\b(careers? (page|portal|section)|official website|apply (on|through|via) (our|the) (website|careers|portal)|linkedin\.com\/company)\b/i.test(t) },
  { id:"specifics", weight:-6, type:"trust",
    title:{en:"Specific role, location and requirements", hi:"स्पष्ट भूमिका, स्थान और आवश्यकताएं"},
    why:{en:"Concrete details (team, location, skills, experience band) are costly to fake consistently.",
         hi:"ठोस विवरण (टीम, स्थान, स्किल, अनुभव सीमा) लगातार नकली बनाना कठिन होता है।"},
    verify:{en:"Cross-check the same details on the company's LinkedIn job post.",
            hi:"उन्हीं विवरणों की जांच कंपनी की LinkedIn जॉब पोस्ट से करें।"},
    test:(t)=>/\b(location|work mode|hybrid|on-?site|remote)\b/i.test(t) && /\b(experience|skills required|responsibilities|qualifications)\b/i.test(t) }
];

const BANDS = [
  { max:24,  key:"safe",    en:"Likely Safe",              hi:"संभवतः सुरक्षित",        color:"#178a4c" },
  { max:49,  key:"verify",  en:"Verify Carefully",         hi:"ध्यान से सत्यापित करें",  color:"#d98a00" },
  { max:74,  key:"high",    en:"High Risk",                hi:"उच्च जोखिम",              color:"#d9534f" },
  { max:100, key:"scam",    en:"Almost Certainly a Scam",  hi:"लगभग निश्चित धोखाधड़ी",   color:"#a4161a" }
];

function analyzeJob(input){
  const c = Object.assign({text:"",company:"",email:"",salary:"",channel:""}, input||{});
  const text = String(c.text||"");
  const triggered = SIGNALS.filter(s=>{ try{ return s.test(text,c); }catch(e){ return false; } });
  let score = 12; /* neutral starting point: an unverified offer is never 0-risk */
  triggered.forEach(s=>{ score += s.weight; });
  score = Math.max(0, Math.min(100, Math.round(score)));
  const band = BANDS.find(b=>score<=b.max) || BANDS[BANDS.length-1];
  const checklist = buildChecklist(triggered, band);
  return { score, band, signals:triggered, checklist,
           company:c.company||"", checkedAt:new Date().toISOString() };
}

function buildChecklist(triggered, band){
  const ids = new Set(triggered.map(s=>s.id));
  const items = [
    {en:"Search the company name + 'scam' and + 'reviews' before replying.", hi:"जवाब देने से पहले कंपनी का नाम + 'scam' और + 'reviews' खोजें."},
    {en:"Open the company's official website yourself (type the domain) and check the role exists on its careers page.", hi:"कंपनी की आधिकारिक वेबसाइट खुद खोलें (डोमेन टाइप करें) और देखें कि भूमिका करियर पेज पर है या नहीं."},
    {en:"Verify the recruiter on LinkedIn: real profile, company listed, reasonable connection count.", hi:"LinkedIn पर रिक्रूटर सत्यापित करें: असली प्रोफ़ाइल, कंपनी दर्ज, उचित कनेक्शन संख्या."}
  ];
  if(ids.has("fee")||ids.has("sensitive")) items.unshift(
    {en:"DO NOT pay anything and DO NOT share OTP/bank/Aadhaar details.", hi:"कुछ भी भुगतान न करें और OTP/बैंक/आधार विवरण साझा न करें."});
  if(ids.has("freeEmail")||ids.has("chatOnly")) items.push(
    {en:"Ask the recruiter to email you from the official company domain.", hi:"रिक्रूटर से आधिकारिक कंपनी डोमेन से ईमेल करने को कहें."});
  if(ids.has("salary")) items.push(
    {en:"Benchmark the salary against the same role on AmbitionBox/Glassdoor.", hi:"वेतन की तुलना AmbitionBox/Glassdoor पर उसी भूमिका से करें."});
  if(band.key==="high"||band.key==="scam") items.push(
    {en:"Report the post/number on the platform and warn friends in your fresher groups.", hi:"पोस्ट/नंबर की प्लेटफ़ॉर्म पर रिपोर्ट करें और अपने फ्रेशर समूहों में दोस्तों को चेतावनी दें."},
    {en:"If you already paid, contact your bank and report at cybercrime.gov.in / call 1930 immediately.", hi:"यदि आप भुगतान कर चुके हैं, तो बैंक से संपर्क करें और cybercrime.gov.in पर रिपोर्ट करें / तुरंत 1930 पर कॉल करें."});
  return items;
}

const SAMPLES = {
  scam:{ company:"", email:"hr.quickjobs@gmail.com", salary:"95000", channel:"whatsapp",
    text:"CONGRATULATIONS!!! You are SELECTED for Data Entry Work From Home job. Earn ₹95,000/month, no experience needed, easy money ghar baithe!!! 100% guaranteed job, direct joining without interview. Only 3 seats left, offer expires today only, hurry!! Pay registration fee of Rs 1499 and refundable security deposit via UPI to confirm your seat. WhatsApp me only. Send Aadhaar card photo, PAN card copy and bank account details for salary process. Urgent joining, pay immediately!!" },
  borderline:{ company:"BrightWeb Solutions", email:"careers.brightweb@gmail.com", salary:"35000", channel:"whatsapp",
    text:"Hello, we at BrightWeb Solutions are hiring a Frontend Developer (fresher) for our Delhi office, hybrid work mode. Skills required: HTML, CSS, JavaScript. Salary 35,000/month. Please share your resume on WhatsApp and we will schedule a call this week. Urgent hiring, immediate joining preferred." },
  legit:{ company:"Nimbus Retail Technologies Pvt Ltd", email:"priya.sharma@nimbusretail.in", salary:"32000", channel:"email",
    text:"Dear candidate, thank you for applying for the Frontend Developer (Fresher) role at Nimbus Retail Technologies Pvt Ltd, Bengaluru. Location: Bengaluru, hybrid work mode. Experience: 0-1 years. Skills required: HTML5, CSS3, JavaScript, Git. Responsibilities include building responsive interfaces with our product team. Our interview process: aptitude test, technical round, then HR round over two weeks. Please apply through our official careers page and verify this role on our LinkedIn company page before your assessment." }
};

if (typeof module !== "undefined" && module.exports) {
  module.exports = { analyzeJob, SIGNALS, BANDS, SAMPLES };
}

/* ---------------- UI (browser only) ---------------- */
if (typeof document !== "undefined") {
  const $ = (id)=>document.getElementById(id);
  let lang = localStorage.getItem("jobshield-lang") || "en";
  let lastResult = null, lastInput = null;

  const I18N = {
    tagline:{en:"Paste a job post or recruiter message. Get an explainable risk score before you reply — or pay.",
             hi:"जॉब पोस्ट या रिक्रूटर का संदेश पेस्ट करें। जवाब देने — या भुगतान करने — से पहले स्पष्ट जोखिम स्कोर पाएं।"},
    jobText:{en:"Job post / recruiter message *", hi:"जॉब पोस्ट / रिक्रूटर का संदेश *"},
    company:{en:"Company name (optional)", hi:"कंपनी का नाम (वैकल्पिक)"},
    email:{en:"Recruiter email (optional)", hi:"रिक्रूटर ईमेल (वैकल्पिक)"},
    salary:{en:"Offered salary ₹/month (optional)", hi:"प्रस्तावित वेतन ₹/माह (वैकल्पिक)"},
    channel:{en:"How did they contact you?", hi:"उन्होंने आपसे कैसे संपर्क किया?"},
    analyse:{en:"Analyse this offer", hi:"इस ऑफर का विश्लेषण करें"},
    samples:{en:"Try a sample:", hi:"नमूना आज़माएं:"},
    sampleScam:{en:"Obvious scam", hi:"स्पष्ट धोखाधड़ी"},
    sampleBorder:{en:"Borderline", hi:"संदिग्ध"},
    sampleLegit:{en:"Legit-looking", hi:"असली जैसा"},
    signals:{en:"Signals found", hi:"मिले संकेत"},
    checklist:{en:"Verification checklist", hi:"सत्यापन चेकलिस्ट"},
    copy:{en:"Copy shareable report", hi:"रिपोर्ट कॉपी करें"},
    copied:{en:"Copied!", hi:"कॉपी हो गया!"},
    history:{en:"Past checks", hi:"पिछली जांचें"},
    clear:{en:"Clear history", hi:"इतिहास साफ़ करें"},
    noHistory:{en:"No checks yet. Your history stays only in this browser.", hi:"अभी कोई जांच नहीं। आपका इतिहास केवल इस ब्राउज़र में रहता है।"},
    riskScore:{en:"Risk score", hi:"जोखिम स्कोर"},
    why:{en:"Why it matters:", hi:"यह क्यों महत्वपूर्ण है:"},
    verify:{en:"Verify:", hi:"सत्यापित करें:"},
    empty:{en:"Please paste the job post or message first.", hi:"कृपया पहले जॉब पोस्ट या संदेश पेस्ट करें।"}
  };
  const t = (k)=> (I18N[k] && I18N[k][lang]) || k;

  function applyLang(){
    document.documentElement.lang = lang === "hi" ? "hi" : "en";
    document.querySelectorAll("[data-i18n]").forEach(el=>{ el.textContent = t(el.dataset.i18n); });
    $("langToggle").textContent = lang === "en" ? "हिंदी" : "English";
    localStorage.setItem("jobshield-lang", lang);
    renderHistory();
    if (lastResult) renderResult(lastResult);
  }

  function readForm(){
    return { text:$("jobText").value, company:$("company").value.trim(),
             email:$("email").value.trim(), salary:$("salary").value, channel:$("channel").value };
  }
  function fillForm(d){
    $("jobText").value=d.text||""; $("company").value=d.company||"";
    $("email").value=d.email||""; $("salary").value=d.salary||""; $("channel").value=d.channel||"";
  }

  function renderResult(r){
    lastResult = r;
    const box = $("result"); box.hidden = false;
    $("verdict").textContent = r.band[lang];
    $("verdict").style.color = r.band.color;
    $("scoreNum").textContent = r.score;
    $("scoreLabel").textContent = t("riskScore") + " / 100";
    const arc = $("gaugeArc"), C = 2*Math.PI*52;
    arc.style.stroke = r.band.color;
    arc.style.strokeDasharray = C;
    arc.style.strokeDashoffset = C * (1 - r.score/100);
    $("signals").innerHTML = r.signals.length ? r.signals.map(s=>
      `<li class="signal ${s.type}">
         <div class="signal-head"><strong>${s.title[lang]}</strong>
         <span class="weight">${s.weight>0?"+":""}${s.weight}</span></div>
         <p><em>${t("why")}</em> ${s.why[lang]}</p>
         <p><em>${t("verify")}</em> ${s.verify[lang]}</p>
       </li>`).join("")
      : `<li class="signal trust"><strong>${lang==="hi"?"कोई प्रमुख चेतावनी संकेत नहीं मिला।":"No major warning signals found."}</strong></li>`;
    $("checklist").innerHTML = r.checklist.map(i=>`<li>${i[lang]}</li>`).join("");
    box.scrollIntoView({behavior:"smooth", block:"nearest"});
  }

  function saveHistory(input, r){
    const h = JSON.parse(localStorage.getItem("jobshield-history")||"[]");
    h.unshift({ input, score:r.score, band:r.band.key, at:r.checkedAt });
    localStorage.setItem("jobshield-history", JSON.stringify(h.slice(0,20)));
    renderHistory();
  }
  function renderHistory(){
    const h = JSON.parse(localStorage.getItem("jobshield-history")||"[]");
    $("historyList").innerHTML = h.length ? h.map((x,i)=>{
      const band = BANDS.find(b=>b.key===x.band)||BANDS[0];
      const label = (x.input.company || x.input.text.slice(0,42) || "Check");
      return `<li><button type="button" class="history-item" data-i="${i}">
        <span class="dot" style="background:${band.color}"></span>
        <span class="history-label">${label.replace(/</g,"&lt;")}</span>
        <strong>${x.score}/100</strong></button></li>`;
    }).join("") : `<li class="muted">${t("noHistory")}</li>`;
    document.querySelectorAll(".history-item").forEach(btn=>{
      btn.addEventListener("click", ()=>{
        const item = h[Number(btn.dataset.i)];
        fillForm(item.input); lastInput = item.input;
        renderResult(analyzeJob(item.input));
      });
    });
  }

  function runAnalysis(){
    const input = readForm();
    if (!input.text.trim()) { $("formError").textContent = t("empty"); $("jobText").focus(); return; }
    $("formError").textContent = "";
    lastInput = input;
    const r = analyzeJob(input);
    renderResult(r); saveHistory(input, r);
  }

  document.addEventListener("DOMContentLoaded", ()=>{
    applyLang();
    $("analyseBtn").addEventListener("click", runAnalysis);
    $("langToggle").addEventListener("click", ()=>{ lang = lang==="en"?"hi":"en"; applyLang(); });
    document.querySelectorAll("[data-sample]").forEach(btn=>{
      btn.addEventListener("click", ()=>{ fillForm(SAMPLES[btn.dataset.sample]); runAnalysis(); });
    });
    $("clearHistory").addEventListener("click", ()=>{
      localStorage.removeItem("jobshield-history"); renderHistory();
    });
    $("copyReport").addEventListener("click", async ()=>{
      if (!lastResult) return;
      const r = lastResult;
      const lines = [
        `JobShield India report — Risk ${r.score}/100 (${r.band.en})`,
        lastInput && lastInput.company ? `Company: ${lastInput.company}` : null,
        "", "Signals:",
        ...r.signals.map(s=>`- [${s.weight>0?"+":""}${s.weight}] ${s.title.en}`),
        "", "Verification checklist:",
        ...r.checklist.map(i=>`- ${i.en}`),
        "", "Checked with JobShield India (rule-based heuristics, not a guarantee)."
      ].filter(Boolean).join("\n");
      try { await navigator.clipboard.writeText(lines); }
      catch(e){ const ta=document.createElement("textarea"); ta.value=lines;
        document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove(); }
      $("copyReport").textContent = t("copied");
      setTimeout(()=>{ $("copyReport").textContent = t("copy"); }, 1800);
    });
  });
}
