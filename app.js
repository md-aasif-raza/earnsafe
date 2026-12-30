/* ============================================================
   Earn Safe — app.js
   Scam analyzer (id-based) + i18n content (EN/HI) + UI wiring.
   The analyzer runs in Node too, for testing.
   ============================================================ */

/* ---------------- Scam analyzer (language-neutral) ---------------- */

var RULE_DEFS = [
  {
    id: "fee", weight: 32,
    patterns: [
      /registration\s*fee/i, /joining\s*fee/i, /security\s*deposit/i,
      /training\s*fee/i, /refundable/i, /processing\s*fee/i, /activation\s*fee/i,
      /fee\s*(bharna|bharni|dena|deni|jama|submit)/i,
      /(paisa|paise|amount|payment).{0,25}(jama|dena|deni|bharna|transfer|deposit)/i,
      /(रजिस्ट्रेशन|रजिस्ट्रेसन|जॉइनिंग|जोइनिंग|सिक्योरिटी|ट्रेनिंग)\s*(फीस|फ़ीस|शुल्क|डिपॉज़िट|डिपॉजिट)/,
      /(फीस|फ़ीस|पैसे?|रुपये)\s*(जमा|भेज|दे)/,
      /₹\s?\d[\d,]*\s*(fee|deposit|charge)/i,
      /(fee|deposit|charge)\s*(of|=|:)?\s*₹?\s?\d[\d,]*/i,
      /(pay|deposit|transfer)\s+(₹|rs\.?|inr)?\s?\d[\d,]*/i
    ]
  },
  {
    id: "otp", weight: 35,
    patterns: [
      /\botp\b/i, /ओटीपी|ओ\.?टी\.?पी/, /one[- ]?time\s*password/i,
      /upi\s*pin/i, /atm\s*pin/i, /\bcvv\b/i,
      /password\s*(share|batao|bata|do|dena|send)/i,
      /(share|send|batao).{0,15}\botp\b/i,
      /screen\s*share/i, /anydesk/i, /teamviewer/i
    ]
  },
  {
    id: "task_scam", weight: 34,
    patterns: [
      /like\s*(karo|karke|and earn|karke paise)/i,
      /task(s)?\s*(complete|poore|poora|karke|karo)/i,
      /commission\s*(per|ka|ke)?\s*(order|task|sale)/i,
      /\busdt\b/i, /\bcrypto(currency)?\b/i, /\bbitcoin\b/i,
      /recharge\s*(karo|karke|ka|ki)/i, /prepaid\s*order/i,
      /grab\s*order/i, /boost\s*(sales|orders)/i,
      /merchant\s*order/i, /order\s*(grab|snatch)/i
    ]
  },
  {
    id: "unrealistic", weight: 22,
    patterns: [
      /(₹|rs\.?|inr)\s?\d{3,6}\s*(\/|\-|per)?\s*(day|din|daily|roz)/i,
      /\d{3,5}\s*(₹|rs\.?|inr)?\s*(per|\/)\s*(day|din|hour|ghanta)/i,
      /guaranteed\s*(income|earning|profit|return)/i,
      /easy\s*money/i, /unlimited\s*(earning|income)/i,
      /ghar\s*baithe\s*.{0,25}(kamao|kamai|earning|income|paisa)/i,
      /daily\s*(earning|income|payment|payout|profit)/i,
      /(lakh|lakhs)\s*(per|every)?\s*(month|mahina|mahine)/i,
      /double\s*(your)?\s*(money|income|profit)/i
    ]
  },
  {
    id: "contact", weight: 16,
    patterns: [
      /telegram\s*(pe|par|per)?\s*(contact|message|join|karo|kare|aa)/i,
      /join\s*(our)?\s*telegram/i, /t\.me\//i,
      /whatsapp\s*(pe|par|per)?\s*(contact|message|karo|kare|aa jao)/i,
      /contact\s*(on)?\s*whatsapp/i,
      /hr\s*(on|pe)\s*(whatsapp|telegram)/i
    ]
  },
  {
    id: "urgency", weight: 12,
    patterns: [
      /limited\s*(slots?|seats?|offer|time)/i,
      /(sirf|only)\s*(aaj|today|abhi)/i,
      /hurry/i, /act\s*now/i, /last\s*chance/i,
      /jaldi\s*(karo|kare|se)/i, /offer\s*expire/i,
      /der\s*mat\s*karo/i
    ]
  },
  {
    id: "nointerview", weight: 14,
    patterns: [
      /no\s*interview/i, /without\s*interview/i,
      /bina\s*interview/i, /direct\s*(joining|selection)/i,
      /instant\s*(joining|selection|approval)/i,
      /selected\s*without/i
    ]
  },
  {
    id: "personal_pay", weight: 26,
    patterns: [
      /(gpay|google\s*pay|phonepe|paytm)\s*(pe|par|per|number)?\s*(bhejo|karo|transfer|pay)/i,
      /upi\s*(id)?\s*(pe|par|per)?\s*(bhejo|transfer|pay|paisa)/i,
      /(transfer|bhejo)\s*(on|to)?\s*(this)?\s*(number|upi)/i,
      /\b\d{10}\b.{0,30}(pay|upi|gpay|phonepe)/i
    ]
  },
  {
    id: "risky_link", weight: 30,
    patterns: [
      /\b(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co|shorturl\.at|wa\.me|t\.me|telegram\.me|chat\.whatsapp\.com)\//i,
      /https?:\/\/\d{1,3}(\.\d{1,3}){3}/i,
      /https?:\/\/[^\s\/]+\.(xyz|top|click|work|buzz|icu|gq|tk|ml|cf|ga|cyou|monster|rest|live|site|online)(\/|\s|$)/i,
      /https?:\/\/[^\s\/]*(-[a-z0-9]+){3,}[^\s\/]*\./i
    ]
  },
  {
    id: "referral_chain", weight: 24,
    patterns: [
      /(refer|invite)\s*(your\s*)?\d*\s*(friends?|dost|log|members?)/i,
      /per\s*referral/i,
      /(₹|rs\.?|inr)\s*\d[\d,]*\s*(per\s*)?(refer|invite)/i,
      /chain\s*(system|income)/i, /level\s*income/i,
      /(team|downline)\s*bonus/i, /add\s*\d+\s*(members|friends)/i,
      /referral\s*(income|bonus|commission)/i,
      /(build|banao)\s*(your\s*|apni\s*)?(team|network)/i,
      /jitna\s*(refer|add)/i
    ]
  },
  {
    id: "gift_prize", weight: 28,
    patterns: [
      /congratulation(s)?!?.{0,60}(won|winner|prize|lottery|gift)/i,
      /you\s*(have)?\s*won/i, /lottery/i, /lucky\s*draw/i,
      /prize\s*(mila|jeeta|jeet)/i, /gift\s*(hamper|voucher)\s*(mila|won)/i,
      /iphone\s*(mila|jeeto|won|free)/i
    ]
  }
];

var GREEN_DEFS = [
  { id: "nofee", patterns: [/no\s*(registration|joining|hidden)?\s*fee/i, /free\s*(registration|joining)/i, /koi\s*fee\s*nahi/i, /without\s*(any)?\s*fee/i] },
  { id: "website", patterns: [/https?:\/\//i, /www\./i, /official\s*website/i, /careers?\s*(page|portal)/i, /\.(com|in|org|ai)\b/i] },
  { id: "interview", patterns: [/interview\s*(hoga|will|process|round)/i, /selection\s*process/i, /test\s*(hoga|will)/i, /screening/i] },
  { id: "written", patterns: [/offer\s*letter/i, /contract/i, /agreement/i, /appointment\s*letter/i, /written\s*(offer|terms)/i] },
  { id: "stipend", patterns: [/stipend/i, /salary\s*(credited|bank)/i, /bank\s*account\s*(me|transfer)/i, /payroll/i] },
  { id: "skill", patterns: [/internship/i, /certificate/i, /portfolio/i, /experience\s*(certificate|letter)/i, /training\s*provided/i] }
];

var GREEN_WEIGHT = 9;

function analyze(text) {
  var flags = [];
  var greens = [];
  var score = 0;
  var t = " " + String(text || "") + " ";
  /* Scrub negated fee phrases so "no registration fee" is not a red flag */
  var scrubbed = t
    .replace(/no\s+(any\s+)?(registration|joining|security|training|processing|activation|hidden)?\s*fees?\b/gi, " ")
    .replace(/without\s+(any\s+)?fees?\b/gi, " ")
    .replace(/fee-?free/gi, " ")
    .replace(/koi\s*fee\s*nahi/gi, " ")
    .replace(/free\s*(registration|joining)/gi, " ");
  var i, j;

  for (i = 0; i < RULE_DEFS.length; i++) {
    var rf = RULE_DEFS[i], hit = false;
    var hay = rf.id === "fee" ? scrubbed : t;
    var found = [];
    for (j = 0; j < rf.patterns.length; j++) {
      var mm = hay.match(rf.patterns[j]);
      if (mm) {
        hit = true;
        var s = mm[0].replace(/\s+/g, " ").trim();
        if (s && s.length <= 60 && found.indexOf(s.toLowerCase()) === -1) found.push(s.toLowerCase());
      }
    }
    if (hit) { flags.push({ id: rf.id, weight: rf.weight, found: found.slice(0, 3) }); score += rf.weight; }
  }
  for (i = 0; i < GREEN_DEFS.length; i++) {
    var gf = GREEN_DEFS[i], ghit = false;
    for (j = 0; j < gf.patterns.length; j++) {
      if (gf.patterns[j].test(t)) { ghit = true; break; }
    }
    if (ghit) { greens.push(gf.id); score -= GREEN_WEIGHT; }
  }

  if (score < 0) score = 0;
  if (score > 100) score = 100;

  var levelKey = score >= 70 ? "danger" : score >= 45 ? "high" : score >= 20 ? "warn" : "safe";
  var urlRe = /(https?:\/\/|www\.)\S+|\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|in|co|org|net|io|ai|app|xyz|top|click|site|online|me|ly)(\/\S*)?/gi;
  var hasUrl = urlRe.test(t);
  var rest = t.replace(urlRe, " ").replace(/[^A-Za-z\u0900-\u097F]/g, "");
  if (levelKey === "safe") {
    if (hasUrl && rest.length < 20) { levelKey = "link"; greens = []; }
    else if (greens.length === 0) levelKey = "unsure";
  }

  return { score: score, levelKey: levelKey, flags: flags, greens: greens, actionKeys: buildActionKeys(flags, score, levelKey === "link", levelKey === "unsure") };
}

function buildActionKeys(flags, score, linkMode, unsureMode) {
  var ids = {};
  for (var i = 0; i < flags.length; i++) ids[flags[i].id] = true;
  var keys = [];

  if (ids.otp) keys.push("a_otp");
  if (ids.fee || ids.personal_pay) keys.push("a_fee");
  if (ids.task_scam) keys.push("a_task");
  if (ids.gift_prize) keys.push("a_prize");
  if (score >= 45) { keys.push("a_report"); keys.push("a_moneygone"); }
  if (ids.contact || score >= 20) keys.push("a_research");
  keys.push("a_trusted");

  if (score < 20) keys = ["a_verify", "a_written", "a_laterfee"];
  if (flags.length === 0 && score < 20 && linkMode) keys = ["a_link1", "a_link2", "a_link3", "a_link4"];
  else if (flags.length === 0 && score < 20 && unsureMode) keys = ["a_verify", "a_research", "a_written", "a_laterfee"];
  return keys.slice(0, 5);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { analyze: analyze };
}

/* ---------------- i18n content ---------------- */

var I18N = {
  en: {
    "nav.check": "Scam Check",
    "nav.earn": "Safe Earning",
    "nav.rules": "Rules",
    "nav.faq": "FAQ",

    "hero.kicker": "For students · 100% free · no signup",
    "hero.h1": 'Money on your mind?<br><span class="grad">Check it first.</span>',
    "hero.sub": 'Got a job offer, an earning app or a Telegram "task"? Paste it here and know in 10 seconds if it\'s a <b>scam or real</b>. Then explore safe, genuine ways to earn online.',
    "cta.check": "🛡️ Run Scam Check",
    "cta.earn": "💼 See safe ways to earn",
    "cta.share": "📤 Share",
    "share.text": "Earn Safe — free tool for students: check if any job or earning offer is a scam in 10 seconds.",
    "share.toast": "Link copied! 📋",
    "hero.privacy": "🔒 Everything runs on your device. Your message is never sent anywhere.",

    "sec1.h2": "Scam Check 🕵️",
    "sec1.p": "Paste the full offer here — WhatsApp message, Telegram post, Instagram ad or email.",
    "check.label": "Paste the offer / message here",
    "check.placeholder": "Example: Congratulations! You are selected for part-time job. Daily earning ₹2000-5000. Just pay ₹499 registration fee...",
    "check.clear": "Clear",
    "check.try": "Or try an example:",
    "check.button": "Check Risk →",
    "chars": "characters",

    "result.riskmax": "/100 risk",
    "result.flags_h": "🚩 Red flags found",
    "result.greens_h": "✅ Good signs",
    "result.actions_h": "👉 What to do now",
    "result.fine": "This tool looks for warning signs; it can't guarantee 100%. Always make the final call yourself.",
    "result.again": "↺ New check",

    "level.safe": "🟢 LOOKS SAFE",
    "level.warn": "🟡 BE CAREFUL",
    "level.high": "🔴 HIGH RISK",
    "level.danger": "⛔ SCAM ALERT",
    "level.link": "🔎 CAN'T JUDGE A LINK",
    "level.unsure": "🟠 NOT ENOUGH INFO",
    "verdict.link": "You pasted only a <b>link</b>. This tool reads the <b>offer text</b>, so it <b>cannot say</b> if the website is safe. Do not trust or log in on it just because nothing was flagged.",
    "verdict.unsure": "No known red flags, but also <b>no good signs</b> (website, interview, written offer). That is <b>not proof it is safe</b>. Verify before you share anything.",
    "flag.risky_link.t": "Suspicious type of link",
    "flag.risky_link.w": "Short links, Telegram/WhatsApp links, raw IP addresses, odd domain endings or very long hyphenated names are often used to hide scam pages.",
    "a_link1": "Never enter OTP, UPI PIN, bank or card details on a site you reached from a message.",
    "a_link2": "Check the <b>exact domain name</b> in the address bar (spelling tricks like 0 for o). Search '<b>sitename scam</b>' on Google.",
    "a_link3": "Open the company's <b>official website</b> yourself by typing it, not by tapping the link.",
    "a_link4": "Paste the <b>message text</b> that came with the link here for a real check.",
    "verdict.safe": "No major <b>red flags</b> found. Still, make the final call yourself — verify the company first.",
    "verdict.warn": "Some <b>warning signs</b> found. Verify the company yourself and ask someone before deciding.",
    "verdict.high": "<b>Serious red flags</b> found. Verify 100% before going ahead — and never pay anything.",
    "verdict.danger": "This message is <b>almost certainly a scam</b>. Do not send money, OTPs or any details. Block and report.",

    "flag.fee.t": "It asks for money first",
    "flag.fee.w": "A real job never asks for a joining fee, security deposit or 'refundable' charge. Asking for money is the biggest scam sign.",
    "flag.otp.t": "It asks for an OTP, PIN or password",
    "flag.otp.w": "Never share an OTP, UPI PIN, ATM PIN or password — no bank or company ever asks. One share can empty your account.",
    "flag.task_scam.t": "Task / recharge / commission model",
    "flag.task_scam.w": "'Like-and-earn', order grabbing, recharge-for-commission — this model shows small profits first, then swallows big money. 100% scam.",
    "flag.unrealistic.t": "The earning claim is unbelievable",
    "flag.unrealistic.w": "Earn thousands a day, guaranteed income — real work doesn't pay this easily. If it sounds too good to be true, it isn't true.",
    "flag.contact.t": "Only reachable on Telegram/WhatsApp",
    "flag.contact.w": "Real companies have an official website and email. If an 'HR' only exists on Telegram or WhatsApp with no website, be careful.",
    "flag.urgency.t": "It pressures you (act fast!)",
    "flag.urgency.w": "'Limited slots', 'today only' — a scammer wants you to pay before you think. Real companies give you time.",
    "flag.nointerview.t": "Direct joining, no interview",
    "flag.nointerview.w": "There's no 'direct selection' without an interview or test, especially for well-paid jobs. It's a trap to catch you quickly.",
    "flag.personal_pay.t": "Asks for payment to a personal UPI/number",
    "flag.personal_pay.w": "A company uses a payment gateway in its own name, not someone's personal UPI. Money sent to a personal account rarely comes back.",
    "flag.referral_chain.t": "Referral-chain / pyramid model",
    "flag.referral_chain.w": "If earning depends on adding more people, it's a pyramid. These always collapse, and most people in them lose money.",
    "flag.gift_prize.t": "Fake lottery / gift / prize",
    "flag.gift_prize.w": "You never bought a lottery ticket, so how did you win? 'You won a prize, pay the fee' is the oldest scam there is.",

    "green.nofee": "Says clearly: no fee",
    "green.website": "Has an official website or company details",
    "green.interview": "Has an interview / selection process",
    "green.written": "Mentions a written offer or contract",
    "green.stipend": "Stipend/salary comes via bank",
    "green.skill": "Skill-based, real work",

    "a_otp": "<b>Do not share</b> any OTP, PIN or password — no matter what they say. One share can empty your account.",
    "a_fee": "<b>Do not pay anything</b> — no fee, no deposit, no 'refundable' amount. Real work never asks for money first.",
    "a_task": "<b>Leave the recharge/task model right away.</b> They show small profits first to make you deposit bigger money.",
    "a_prize": "<b>Ignore the 'you won a prize' message.</b> You never bought a ticket, so you never won.",
    "a_report": "<b>Block and report</b> this message — WhatsApp and Telegram both have a report option.",
    "a_moneygone": "If money is already gone: call <b>1930</b> right away or report at <b>cybercrime.gov.in</b>. The faster you act, the better the chance.",
    "a_research": "Google the company name + <b>'scam'</b>. Check the official website and reviews yourself.",
    "a_trusted": "If confused, show this message to <b>someone you trust</b> — a sibling, friend or teacher. Two pairs of eyes catch scams faster.",
    "a_verify": "Verify the company's <b>official website and address</b> yourself.",
    "a_written": "Ask for the offer details <b>in writing</b> (pay, work, timing).",
    "a_laterfee": "If it ever asks for a fee or deposit later — <b>that's the scam</b>.",

    "sec2.h2": "Safe ways to earn 💼",
    "sec2.p": "Realistic options students can actually do. Each with an honest reality check — no fake promises.",
    "sec2.fine": "⚠️ Remember: if <b>any</b> platform or person asks for money to join, it's a scam — no matter how big the name sounds.",
    "earn.pay": "PAY",
    "earn.start": "START",
    "earn.safety": "SAFETY",
    "earn.risk": "LOW RISK",
    "earn.visit": "Open",
    "intro.tag": "Scam check for students",
    "result.copy": "📋 Copy report",
    "report.copied": "Report copied! 📋",
    "input.hint": "Tip: Ctrl+Enter for a quick check",
    "flag.found": "Found in your text:",
    "how.sum": "How is this score calculated?",
    "how.body": "Each warning sign adds points (a fee request adds the most, then OTP/PIN requests, task or recharge models, unrealistic pay). Each good sign (website, interview, written offer) removes a few points. The total is capped from 0 to 100. Under 20 = looks okay, 20-44 = be careful, 45+ = high risk. It is a guide based on patterns, not a guarantee.",
    "stats.check": "sec scam check",
    "stats.signals": "scam signals",
    "stats.paths": "safe earn paths",
    "stats.private": "on-device & private",

    "sec3.h2": "7 Golden Rules 📏",
    "sec3.p": "Remember these 7 rules and 95% of scams can't even touch you.",

    "sec4.h2": "Common questions ❓",
    "sec4.p": "Straight answers, no jargon.",

    "footer.l1": "<b>Earn Safe</b> — for students, by a student. 🛡️",
    "footer.l2": "This site gives general advice, not legal or financial guarantees. If you face cyber fraud, call <b>1930</b> or report at <b>cybercrime.gov.in</b> immediately."
  },

  hi: {
    "nav.check": "स्कैम चेक",
    "nav.earn": "सुरक्षित कमाई",
    "nav.rules": "नियम",
    "nav.faq": "सवाल",

    "hero.kicker": "स्टूडेंट्स के लिए · 100% फ्री · कोई साइनअप नहीं",
    "hero.h1": 'पैसा कमाना है?<br><span class="grad">पहले चेक करें।</span>',
    "hero.sub": 'जॉब ऑफर, अर्निंग ऐप या Telegram वाला "टास्क" — कुछ भी हो, यहाँ पेस्ट करें और 10 सेकंड में जानें <b>स्कैम है या असली</b>। फिर देखें ऑनलाइन कमाई के सुरक्षित और असली तरीके।',
    "cta.check": "🛡️ स्कैम चेक करें",
    "cta.earn": "💼 सुरक्षित कमाई देखें",
    "cta.share": "📤 शेयर करें",
    "share.text": "Earn Safe — स्टूडेंट्स के लिए फ्री टूल: कोई भी जॉब या अर्निंग ऑफर स्कैम है या नहीं, 10 सेकंड में चेक करें।",
    "share.toast": "लिंक कॉपी हो गया! 📋",
    "hero.privacy": "🔒 सब कुछ आपके ही डिवाइस पर होता है। आपका मैसेज कहीं नहीं भेजा जाता।",

    "sec1.h2": "स्कैम चेक 🕵️",
    "sec1.p": "जो भी ऑफर मिला है — WhatsApp मैसेज, Telegram पोस्ट, Instagram ऐड या ईमेल — पूरा यहाँ पेस्ट करें।",
    "check.label": "ऑफर / मैसेज यहाँ पेस्ट करें",
    "check.placeholder": "उदाहरण: Congratulations! You are selected for part-time job. Daily earning ₹2000-5000. Just pay ₹499 registration fee...",
    "check.clear": "साफ़ करें",
    "check.try": "या एक उदाहरण आज़माएँ:",
    "check.button": "जोखिम चेक करें →",
    "chars": "अक्षर",

    "result.riskmax": "/100 जोखिम",
    "result.flags_h": "🚩 मिले red flags",
    "result.greens_h": "✅ अच्छे संकेत",
    "result.actions_h": "👉 अब क्या करें",
    "result.fine": "ये टूल warning signs ढूँढता है, 100% गारंटी नहीं देता। आख़िरी फ़ैसला हमेशा अपनी समझ से लें।",
    "result.again": "↺ नया चेक",

    "level.safe": "🟢 सुरक्षित लगता है",
    "level.warn": "🟡 सावधान रहें",
    "level.high": "🔴 ज़्यादा जोखिम",
    "level.danger": "⛔ स्कैम अलर्ट",
    "level.link": "🔎 लिंक जाँचा नहीं जा सकता",
    "level.unsure": "🟠 जानकारी कम है",
    "verdict.link": "आपने सिर्फ़ एक <b>लिंक</b> डाला है। ये टूल <b>ऑफ़र का टेक्स्ट</b> पढ़ता है, इसलिए <b>वेबसाइट सुरक्षित है या नहीं ये नहीं बता सकता</b>। कुछ फ़्लैग न होने से उस पर भरोसा या लॉगिन न करें।",
    "verdict.unsure": "कोई जाना-पहचाना red flag नहीं मिला, लेकिन <b>अच्छे संकेत भी नहीं</b> (वेबसाइट, इंटरव्यू, लिखित ऑफ़र)। इसका मतलब <b>सुरक्षित होना नहीं</b> है। कुछ भी शेयर करने से पहले वेरिफ़ाई करें।",
    "flag.risky_link.t": "संदिग्ध तरह का लिंक",
    "flag.risky_link.w": "शॉर्ट लिंक, Telegram/WhatsApp लिंक, IP एड्रेस, अजीब डोमेन या बहुत लंबे हाइफ़न वाले नाम अक्सर स्कैम पेज छुपाने के लिए होते हैं।",
    "a_link1": "मैसेज से मिली साइट पर OTP, UPI PIN, बैंक या कार्ड डिटेल कभी न डालें।",
    "a_link2": "एड्रेस बार में <b>सही डोमेन नाम</b> देखें (o की जगह 0 जैसी चालें)। Google पर '<b>साइट का नाम scam</b>' सर्च करें।",
    "a_link3": "कंपनी की <b>ऑफ़िशियल वेबसाइट</b> खुद टाइप करके खोलें, लिंक टैप करके नहीं।",
    "a_link4": "लिंक के साथ आया <b>मैसेज का टेक्स्ट</b> यहाँ पेस्ट करें, तब असली चेक होगा।",
    "verdict.safe": "कोई बड़ा <b>red flag</b> नहीं मिला। फिर भी आख़िरी फ़ैसला अपनी समझ से — कंपनी पहले खुद चेक करें।",
    "verdict.warn": "कुछ <b>warning signs</b> मिले हैं। कंपनी खुद वेरिफाई करें और फ़ैसला करने से पहले किसी से पूछें।",
    "verdict.high": "इसमें <b>गंभीर red flags</b> हैं। आगे बढ़ने से पहले 100% वेरिफाई करें — और पैसा बिल्कुल न दें।",
    "verdict.danger": "ये मैसेज <b>लगभग पक्का स्कैम</b> है। पैसा, OTP या कोई जानकारी न दें। ब्लॉक करके रिपोर्ट करें।",

    "flag.fee.t": "पहले पैसे माँग रहा है",
    "flag.fee.w": "असली काम कभी जॉइनिंग फीस, सिक्योरिटी डिपॉज़िट या 'रिफंडेबल' चार्ज नहीं माँगता। पैसे माँगना ही सबसे बड़ा स्कैम संकेत है।",
    "flag.otp.t": "OTP, PIN या पासवर्ड माँग रहा है",
    "flag.otp.w": "OTP, UPI PIN, ATM PIN या पासवर्ड किसी को न दें — कोई बैंक या कंपनी कभी नहीं माँगती। एक बार दिया और अकाउंट खाली हो सकता है।",
    "flag.task_scam.t": "टास्क / रिचार्ज / कमीशन वाला मॉडल",
    "flag.task_scam.w": "'लाइक करो-पैसा कमाओ', ऑर्डर ग्रैब करना, रिचार्ज करके कमीशन — ये मॉडल पहले छोटा प्रॉफिट दिखाता है, फिर बड़ा पैसा डुबो देता है। 100% स्कैम।",
    "flag.unrealistic.t": "कमाई का दावा अविश्वसनीय है",
    "flag.unrealistic.w": "रोज़ हज़ारों कमाओ, गारंटीड इनकम — असली काम में इतना आसान पैसा नहीं मिलता। जो सच से ज़्यादा अच्छा लगे, वो सच नहीं होता।",
    "flag.contact.t": "सिर्फ Telegram/WhatsApp पर बात",
    "flag.contact.w": "असली कंपनियों की ऑफिशियल वेबसाइट और ईमेल होती है। अगर 'HR' सिर्फ Telegram या WhatsApp पर है और कोई वेबसाइट नहीं, तो सावधान रहें।",
    "flag.urgency.t": "दबाव बना रहा है (जल्दी करो!)",
    "flag.urgency.w": "'Limited slots', 'सिर्फ आज' — स्कैमर चाहता है कि आप सोचो नहीं, तुरंत पैसा दो। असली कंपनियाँ सोचने का समय देती हैं।",
    "flag.nointerview.t": "बिना इंटरव्यू डायरेक्ट जॉइनिंग",
    "flag.nointerview.w": "बिना इंटरव्यू या टेस्ट के 'डायरेक्ट सलेक्शन' नहीं होता, ख़ासकर अच्छी सैलरी वाली नौकरी में। ये बस जल्दी फँसाने का तरीका है।",
    "flag.personal_pay.t": "Personal UPI/नंबर पर पेमेंट कह रहा है",
    "flag.personal_pay.w": "कंपनी अपने नाम का पेमेंट गेटवे इस्तेमाल करती है, किसी के पर्सनल UPI का नहीं। पर्सनल अकाउंट में गया पैसा शायद ही वापस आए।",
    "flag.referral_chain.t": "रेफरल-चेन / पिरामिड मॉडल",
    "flag.referral_chain.w": "अगर कमाई और लोगों को जोड़ने पर टिकी है, तो ये पिरामिड है। ये हमेशा गिरते हैं, और ज़्यादातर लोग इसमें पैसा खोते हैं।",
    "flag.gift_prize.t": "लॉटरी / गिफ्ट / प्राइज़ का झूठ",
    "flag.gift_prize.w": "आपने कोई लॉटरी खरीदी ही नहीं, तो जीते कैसे? 'प्राइज़ मिला है, फीस भरो' सबसे पुराना स्कैम है।",

    "green.nofee": "साफ़ कह रहा है: कोई फीस नहीं",
    "green.website": "ऑफिशियल वेबसाइट या कंपनी की जानकारी है",
    "green.interview": "इंटरव्यू / सलेक्शन प्रोसेस है",
    "green.written": "लिखित ऑफर या कॉन्ट्रैक्ट की बात है",
    "green.stipend": "स्टाइपेंड/सैलरी बैंक से आएगी",
    "green.skill": "स्किल-बेस्ड असली काम है",

    "a_otp": "OTP, PIN या पासवर्ड <b>बिल्कुल न दें</b> — सामने वाला कुछ भी कहे। एक बार दिया और अकाउंट जा सकता है।",
    "a_fee": "कोई भी पेमेंट <b>न करें</b> — न फीस, न डिपॉज़िट, न 'रिफंडेबल' अमाउंट। असली काम पहले पैसा नहीं माँगता।",
    "a_task": "रिचार्ज/टास्क वाला मॉडल <b>तुरंत छोड़ दें</b>। पहले छोटा प्रॉफिट दिखाकर ही बड़ा पैसा निकलवाते हैं।",
    "a_prize": "'प्राइज़ मिला है' वाला मैसेज <b>अनदेखा करें</b>। आपने कुछ खरीदा नहीं, तो कुछ जीता भी नहीं।",
    "a_report": "इस मैसेज को <b>ब्लॉक/रिपोर्ट करें</b> — WhatsApp और Telegram दोनों में रिपोर्ट ऑप्शन होता है।",
    "a_moneygone": "अगर पैसा पहले से गया है: तुरंत <b>1930</b> पर कॉल करें या <b>cybercrime.gov.in</b> पर रिपोर्ट करें। जितनी जल्दी, उतना बेहतर।",
    "a_research": "कंपनी का नाम Google पर <b>'scam'</b> लिखकर सर्च करें। ऑफिशियल वेबसाइट और रिव्यू खुद देखें।",
    "a_trusted": "कंफ्यूज़न हो तो ये मैसेज <b>किसी भरोसेमंद को दिखाएं</b> — भाई, दोस्त या टीचर। दो नज़रें स्कैम जल्दी पकड़ लेती हैं।",
    "a_verify": "कंपनी की <b>ऑफिशियल वेबसाइट और पता</b> खुद वेरिफाई करें।",
    "a_written": "ऑफर की डिटेल्स <b>लिखित में</b> माँगें (सैलरी, काम, टाइमिंग)।",
    "a_laterfee": "अगर बाद में कभी फीस या डिपॉज़िट माँगे — <b>वही स्कैम है</b>।",

    "sec2.h2": "सुरक्षित कमाई के तरीके 💼",
    "sec2.p": "वास्तविक विकल्प जो स्टूडेंट्स सच में कर सकते हैं। हर एक के साथ ईमानदार रियलिटी चेक — कोई झूठे वादे नहीं।",
    "sec2.fine": "⚠️ याद रखें: अगर <b>कोई भी</b> प्लेटफॉर्म या व्यक्ति जुड़ने के लिए पैसा माँगे, तो वो स्कैम है — नाम चाहे कितना भी बड़ा हो।",
    "earn.pay": "कमाई",
    "earn.start": "शुरुआत",
    "earn.safety": "सावधानी",
    "earn.risk": "कम जोखिम",
    "earn.visit": "खोलें",
    "intro.tag": "स्टूडेंट्स के लिए स्कैम चेक",
    "result.copy": "📋 रिपोर्ट कॉपी करें",
    "report.copied": "रिपोर्ट कॉपी हो गई! 📋",
    "input.hint": "टिप: Ctrl+Enter से जल्दी चेक करें",
    "flag.found": "आपके टेक्स्ट में मिला:",
    "how.sum": "ये स्कोर कैसे बनता है?",
    "how.body": "हर warning sign पर पॉइंट जुड़ते हैं (फ़ीस माँगना सबसे ज़्यादा, फिर OTP/PIN माँगना, टास्क या रिचार्ज मॉडल, अवास्तविक कमाई)। हर अच्छे संकेत (वेबसाइट, इंटरव्यू, लिखित ऑफ़र) पर कुछ पॉइंट घटते हैं। कुल स्कोर 0 से 100 के बीच रहता है। 20 से कम = ठीक लगता है, 20-44 = सावधान रहें, 45+ = ज़्यादा ख़तरा। ये पैटर्न पर आधारित गाइड है, गारंटी नहीं।",
    "stats.check": "सेकंड स्कैम चेक",
    "stats.signals": "स्कैम सिग्नल",
    "stats.paths": "सुरक्षित रास्ते",
    "stats.private": "डिवाइस पर, प्राइवेट",

    "sec3.h2": "7 गोल्डन रूल्स 📏",
    "sec3.p": "ये 7 नियम याद रखें, तो 95% स्कैम आपको छू भी नहीं पाएंगे।",

    "sec4.h2": "आम सवाल ❓",
    "sec4.p": "सीधे जवाब, कोई घुमाव नहीं।",

    "footer.l1": "<b>Earn Safe</b> — स्टूडेंट्स के लिए, एक स्टूडेंट से। 🛡️",
    "footer.l2": "ये साइट सामान्य सलाह देती है, कानूनी या आर्थिक गारंटी नहीं। साइबर फ्रॉड हो जाए तो तुरंत <b>1930</b> पर कॉल करें या <b>cybercrime.gov.in</b> पर रिपोर्ट करें।"
  }
};

var CONTENT = {
  en: {
    examples: [
      { label: "🚨 Classic scam", text: "Congratulations! You are selected for part-time job. Work from home, daily earning ₹2000-5000. No interview, direct joining. Sirf ₹499 registration fee jama karo (refundable). Limited slots, jaldi karo! Contact HR on Telegram." },
      { label: "✅ Real internship", text: "Internship opening: Content Writing Intern at a media startup. Stipend ₹5,000/month, 3 months, work from home. Selection process: one short writing test + interview round. Apply on our official website careers page. No registration fee. Offer letter will be provided." },
      { label: "🤔 Confusing offer", text: "Data entry work from home. ₹50 per form, 20 forms a day possible. Company name given but no website. All communication on WhatsApp only. Training ke liye ₹200 charge lagega jo pehle payment me adjust ho jayega." }
    ],
    earn: [
      { icon: "🎬", title: "Freelancing", site: "Fiverr", url: "https://www.fiverr.com", desc: "Work from your skill: video editing, thumbnails, design, writing, web design.", pay: "₹2k–20k/month to start (depends on skill)", start: "Pick 1 skill → make 3 sample works → build a profile on Fiverr/Upwork/LinkedIn.", safety: "Take payment outside the platform only when there's trust. Never pay a person for 'connects'." },
      { icon: "📱", title: "Content Creation", site: "YouTube", url: "https://www.youtube.com", desc: "Reels, YouTube, shayari, editing — grow your own page.", pay: "₹0 at first; brand deals in 6–12 months", start: "Pick one topic → post daily/weekly → consistency is everything.", safety: "If someone asks you to pay first for a 'paid promotion', it's a scam. Keep collabs in writing." },
      { icon: "📚", title: "Online Tutoring", site: "Superprof", url: "https://www.superprof.co.in", desc: "Teach juniors or school kids in your strong subject.", pay: "₹200–500/hour", start: "Tell your area/college → give a free demo class → fix timings.", safety: "Take fees monthly in advance. Online? Make a first-class-then-payment rule." },
      { icon: "🤖", title: "AI & Data Work", site: "OpenTrain", url: "https://www.opentrain.ai/jobs/country/india/", desc: "Data annotation, transcription, app testing — AI companies need it.", pay: "₹100–300/hour realistically", start: "Sign up on well-known platforms → start with small tasks → check payment proofs.", safety: "Any platform asking a joining or 'training fee' is fake. Check payment proofs first." },
      { icon: "💼", title: "Internships", site: "Internshala", url: "https://www.internshala.com", desc: "Part-time or summer internships alongside college — experience plus stipend.", pay: "₹2k–15k/month + certificate", start: "Build a profile on Internshala/LinkedIn → apply to 5 a day → keep your resume clean.", safety: "'Pay first for a paid internship' = scam. A real process always has an interview." },
      { icon: "🎓", title: "Campus & Skills", desc: "Campus ambassador, fest work, or make resumes/PPTs/posters for friends.", pay: "₹500–5k/month + network", start: "Join college societies → show your skill → start with small gigs.", safety: "If an ambassador program says 'buy the kit', skip it. Real programs are free to join." }
    ],
    rules: [
      "<b>Asks for a fee or deposit = scam.</b> Real work never asks for money. Full stop.",
      "<b>Never share OTP, UPI PIN or passwords</b> — not even with a 'bank' or 'company'.",
      "<b>'Guaranteed income' is a lie.</b> Real work comes with no guarantees.",
      "<b>Only Telegram/WhatsApp</b> contact and no website = red flag.",
      "Google the company name + <b>'scam'</b>. Takes 2 minutes.",
      "<b>Recharge/task/like-and-earn</b> models are 100% scams — they bait you with small profits first.",
      "Confused? <b>Show it to someone you trust</b>. Lost money? Call <b>1930</b> right away."
    ],
    faq: [
      { q: "Is Earn Safe free?", a: "Yes, 100% free. No signup, no ads, nothing hidden. It was built for students." },
      { q: "How does the scam check work?", a: "It scans the message you paste for known warning signs — fees, OTP requests, unbelievable earnings, pressure tactics — right on your device. Nothing is uploaded or stored anywhere." },
      { q: "It says 'looks safe'. Am I 100% safe?", a: "No tool can promise that. It only means no known red flags were found. Always verify the company yourself before sharing anything." },
      { q: "I already paid money. What should I do?", a: "Call <b>1930</b> (cyber fraud helpline) immediately or report at <b>cybercrime.gov.in</b>. The faster you report, the better the chance of freezing the money." },
      { q: "Who built this?", a: "A BCA student from India, for the Deploy With Embarko Student Challenge — so other students don't lose money the way so many do." }
    ]
  },

  hi: {
    examples: [
      { label: "🚨 क्लासिक स्कैम", text: "Congratulations! You are selected for part-time job. Work from home, daily earning ₹2000-5000. No interview, direct joining. Sirf ₹499 registration fee jama karo (refundable). Limited slots, jaldi karo! Contact HR on Telegram." },
      { label: "✅ असली इंटर्नशिप", text: "Internship opening: Content Writing Intern at a media startup. Stipend ₹5,000/month, 3 months, work from home. Selection process: one short writing test + interview round. Apply on our official website careers page. No registration fee. Offer letter will be provided." },
      { label: "🤔 कन्फ्यूज़िंग ऑफर", text: "Data entry work from home. ₹50 per form, 20 forms a day possible. Company name given but no website. All communication on WhatsApp only. Training ke liye ₹200 charge lagega jo pehle payment me adjust ho jayega." }
    ],
    earn: [
      { icon: "🎬", title: "फ्रीलांसिंग", site: "Fiverr", url: "https://www.fiverr.com", desc: "अपनी स्किल से काम: वीडियो एडिटिंग, थंबनेल, डिज़ाइन, राइटिंग, वेब डिज़ाइन।", pay: "शुरुआत में ₹2k–20k/महीना (स्किल पर निर्भर)", start: "1 स्किल चुनें → 3 सैंपल काम बनाएं → Fiverr/Upwork/LinkedIn पर प्रोफाइल बनाएं।", safety: "प्लेटफ़ॉर्म के बाहर पेमेंट तभी लें जब भरोसा हो। किसी व्यक्ति को 'connects' के लिए पैसा न दें।" },
      { icon: "📱", title: "कंटेंट क्रिएशन", site: "YouTube", url: "https://www.youtube.com", desc: "रील्स, YouTube, शायरी, एडिटिंग — अपना पेज ग्रो करें।", pay: "शुरू में ₹0, 6–12 महीने में ब्रांड डील्स", start: "एक टॉपिक चुनें → रोज़/हफ़्ते में पोस्ट करें → कंसिस्टेंसी ही सब कुछ है।", safety: "'पेड प्रमोशन' के नाम पर पहले पैसा माँगे तो स्कैम। कोलैब हमेशा लिखित में रखें।" },
      { icon: "📚", title: "ऑनलाइन ट्यूटरिंग", site: "Superprof", url: "https://www.superprof.co.in", desc: "अपने मज़बूत सब्जेक्ट में जूनियर्स या स्कूल के बच्चों को पढ़ाएं।", pay: "₹200–500/घंटा", start: "अपने एरिया/कॉलेज में बताएं → फ़्री डेमो क्लास दें → टाइमिंग तय करें।", safety: "फ़ीस एडवांस में मंथली लें। ऑनलाइन हो तो पहले क्लास, फिर पेमेंट का नियम बनाएं।" },
      { icon: "🤖", title: "AI और डेटा वर्क", site: "OpenTrain", url: "https://www.opentrain.ai/jobs/country/india/", desc: "डेटा एनोटेशन, ट्रांसक्रिप्शन, ऐप टेस्टिंग — AI कंपनियों को चाहिए।", pay: "वास्तविक रूप से ₹100–300/घंटा", start: "जानी-मानी प्लेटफ़ॉर्म्स पर साइनअप → छोटे टास्क से शुरू → पेमेंट प्रूफ चेक करें।", safety: "जो प्लेटफ़ॉर्म जॉइनिंग या 'ट्रेनिंग फ़ीस' माँगे, वो फ़ेक है। पेमेंट प्रूफ पहले देखें।" },
      { icon: "💼", title: "इंटर्नशिप्स", site: "Internshala", url: "https://www.internshala.com", desc: "कॉलेज के साथ पार्ट-टाइम या समर इंटर्नशिप — एक्सपीरियंस + स्टाइपेंड।", pay: "₹2k–15k/महीना + सर्टिफ़िकेट", start: "Internshala/LinkedIn पर प्रोफ़ाइल → रोज़ 5 अप्लाई → रिज़्यूमे साफ़ रखें।", safety: "'पेड इंटर्नशिप के लिए पहले पे करो' = स्कैम। असली प्रोसेस में इंटरव्यू हमेशा होता है।" },
      { icon: "🎓", title: "कैंपस और स्किल्स", desc: "कैंपस एंबेसडर, फ़ेस्ट वर्क, या दोस्तों के लिए रिज़्यूमे/PPT/पोस्टर बनाएं।", pay: "₹500–5k/महीना + नेटवर्क", start: "कॉलेज सोसाइटीज़ जॉइन करें → अपनी स्किल दिखाएं → छोटे काम से शुरू करें।", safety: "एंबेसडर प्रोग्राम 'किट ख़रीदो' बोले तो नहीं। असली प्रोग्राम फ़्री में जॉइन होता है।" }
    ],
    rules: [
      "<b>फ़ीस या डिपॉज़िट माँगे = स्कैम।</b> असली काम कभी पैसा नहीं माँगता। बस।",
      "<b>OTP, UPI PIN, पासवर्ड</b> किसी को नहीं — 'बैंक' या 'कंपनी' को भी नहीं।",
      "<b>'गारंटीड इनकम' झूठ है।</b> असली काम की कोई गारंटी नहीं होती।",
      "सिर्फ़ <b>Telegram/WhatsApp</b> पर बात + कोई वेबसाइट नहीं = red flag।",
      "कंपनी का नाम <b>Google + 'scam'</b> लिखकर सर्च करें। 2 मिनट लगते हैं।",
      "<b>रिचार्ज/टास्क/लाइक-करो</b> वाला मॉडल 100% स्कैम है — पहले छोटा प्रॉफ़िट दिखाकर फँसाते हैं।",
      "कंफ्यूज़न हो तो <b>किसी भरोसेमंद को दिखाएं</b>। पैसा गया तो तुरंत <b>1930</b> पर कॉल करें।"
    ],
    faq: [
      { q: "क्या Earn Safe फ्री है?", a: "हाँ, 100% फ्री। कोई साइनअप नहीं, कोई ऐड नहीं, कुछ छिपा नहीं। ये स्टूडेंट्स के लिए बनाया गया है।" },
      { q: "स्कैम चेक कैसे काम करता है?", a: "ये आपके पेस्ट किए मैसेज को जाने-पहचाने warning signs — फ़ीस, OTP माँगना, अविश्वसनीय कमाई, दबाव वाली बातें — के लिए आपके ही डिवाइस पर स्कैन करता है। कुछ भी अपलोड या सेव नहीं होता।" },
      { q: "'सुरक्षित लगता है' आया। क्या मैं 100% सुरक्षित हूँ?", a: "कोई टूल इसकी गारंटी नहीं दे सकता। इसका मतलब बस इतना है कि कोई जाना-पहचाना red flag नहीं मिला। कुछ भी शेयर करने से पहले कंपनी ख़ुद वेरिफ़ाई करें।" },
      { q: "मैंने पैसा पहले ही दे दिया। अब क्या करूँ?", a: "तुरंत <b>1930</b> (साइबर फ़्रॉड हेल्पलाइन) पर कॉल करें या <b>cybercrime.gov.in</b> पर रिपोर्ट करें। जितनी जल्दी रिपोर्ट करेंगे, पैसा रुकने का चांस उतना बेहतर।" },
      { q: "ये किसने बनाया?", a: "भारत के एक BCA स्टूडेंट ने, Deploy With Embarko Student Challenge के लिए — ताकि बाकी स्टूडेंट्स का पैसा न डूबे।" }
    ]
  }
};

/* ---------------- UI wiring (browser only) ---------------- */

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", function () {

    var lang = "en";
    try {
      var saved = localStorage.getItem("earnSafeLang");
      if (saved === "hi" || saved === "en") lang = saved;
    } catch (e) {}

    var input = document.getElementById("offer-input");
    var checkBtn = document.getElementById("check-btn");
    var charCount = document.getElementById("char-count");
    var chipsBox = document.getElementById("example-chips");
    var result = document.getElementById("result");
    var gaugeFill = document.getElementById("gauge-fill");
    var needle = document.getElementById("gauge-needle");
    var ARC = 264;
    var lastAnalysis = null;

    function t(key) { return I18N[lang][key] || I18N.en[key] || key; }

    function applyStatic() {
      document.documentElement.lang = lang;
      document.querySelectorAll("[data-i18n]").forEach(function (el) {
        el.innerHTML = t(el.getAttribute("data-i18n"));
      });
      document.querySelectorAll("[data-i18n-ph]").forEach(function (el) {
        el.placeholder = t(el.getAttribute("data-i18n-ph"));
      });
      document.querySelectorAll(".lang-toggle button").forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-lang") === lang);
      });
      syncCount();
    }

    function renderChips() {
      chipsBox.innerHTML = "";
      CONTENT[lang].examples.forEach(function (ex) {
        var b = document.createElement("button");
        b.type = "button";
        b.className = "chip";
        b.textContent = ex.label;
        b.addEventListener("click", function () {
          input.value = ex.text;
          syncInput();
          input.focus();
        });
        chipsBox.appendChild(b);
      });
    }

    function renderEarn() {
      var grid = document.getElementById("earn-grid");
      grid.innerHTML = "";
      CONTENT[lang].earn.forEach(function (c) {
        var el = document.createElement("div");
        el.className = "earn-card";
        el.innerHTML =
          '<div class="earn-top"><span class="earn-icon">' + c.icon + '</span>' +
          '<div><div class="earn-title">' + c.title + '</div>' +
          '<div class="earn-desc">' + c.desc + '</div></div>' +
          '<span class="risk-pill">' + t("earn.risk") + '</span></div>' +
          '<div class="earn-rows">' +
          '<div class="earn-row"><span class="k">' + t("earn.pay") + '</span><span class="v"><b>' + c.pay + '</b></span></div>' +
          '<div class="earn-row"><span class="k">' + t("earn.start") + '</span><span class="v">' + c.start + '</span></div>' +
          '<div class="earn-row"><span class="k">' + t("earn.safety") + '</span><span class="v">' + c.safety + '</span></div>' +
        (c.url ? '<a class="earn-link" href="' + c.url + '" target="_blank" rel="noopener noreferrer">' + t("earn.visit") + ' ' + c.site + ' ↗</a>' : '') +
          "</div>";
        grid.appendChild(el);
      });
    }

    function renderRules() {
      var rl = document.getElementById("rules-list");
      rl.innerHTML = "";
      CONTENT[lang].rules.forEach(function (r) {
        var li = document.createElement("li");
        li.innerHTML = r;
        rl.appendChild(li);
      });
    }

    function renderFAQ() {
      var box = document.getElementById("faq-list");
      box.innerHTML = "";
      CONTENT[lang].faq.forEach(function (f) {
        var d = document.createElement("details");
        d.className = "faq-item";
        var s = document.createElement("summary");
        s.textContent = f.q;
        var body = document.createElement("div");
        body.className = "faq-a";
        body.innerHTML = f.a;
        d.appendChild(s);
        d.appendChild(body);
        box.appendChild(d);
      });
    }

    /* Share */
    var toastEl = document.getElementById("toast");
    var toastTimer = null;
    function showToast(key) {
      toastEl.textContent = t(key || "share.toast");
      toastEl.classList.add("show");
      if (toastTimer) clearTimeout(toastTimer);
      toastTimer = setTimeout(function () { toastEl.classList.remove("show"); }, 2200);
    }
    document.getElementById("share-btn").addEventListener("click", function () {
      var data = {
        title: "Earn Safe",
        text: t("share.text"),
        url: "https://earn-safe.embarko.app"
      };
      function copyFallback() {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          var done = false;
          var finish = function () { if (!done) { done = true; showToast(); } };
          navigator.clipboard.writeText(data.url).then(finish, finish);
          setTimeout(finish, 1200);
        } else {
          showToast();
        }
      }
      if (navigator.share) {
        navigator.share(data).catch(function (err) {
          if (err && err.name === "AbortError") return;
          copyFallback();
        });
      } else {
        copyFallback();
      }
    });

    function syncCount() {
      var len = input.value.trim().length;
      charCount.textContent = len + " " + t("chars");
      checkBtn.disabled = len < 10;
    }
    function syncInput() { syncCount(); }
    input.addEventListener("input", syncInput);

    document.getElementById("clear-btn").addEventListener("click", function () {
      input.value = "";
      syncInput();
      input.focus();
    });

    /* Language toggle */
    document.querySelectorAll(".lang-toggle button").forEach(function (b) {
      b.addEventListener("click", function () {
        lang = b.getAttribute("data-lang");
        try { localStorage.setItem("earnSafeLang", lang); } catch (e) {}
        applyStatic();
        renderChips();
        renderEarn();
        renderRules();
        renderFAQ();
        renderStats();
        if (lastAnalysis) renderResult(lastAnalysis, true);
      });
    });

    /* Gauge + result */
    var forceAmber = false;
    function setGauge(score) {
      var frac = score / 100;
      gaugeFill.style.strokeDashoffset = String(ARC * (1 - frac));
      needle.style.transform = "rotate(" + (-90 + frac * 180) + "deg)";
      gaugeFill.style.stroke = forceAmber ? "#f59e0b" : score >= 45 ? "#ef4444" : score >= 20 ? "#f59e0b" : "#22c55e";
    }

    function countUp(target) {
      var el = document.getElementById("score-num");
      var start = null, dur = 900;
      function step(ts) {
        if (!start) start = ts;
        var p = Math.min((ts - start) / dur, 1);
        el.textContent = Math.round((1 - Math.pow(1 - p, 3)) * target);
        if (p < 1) requestAnimationFrame(step);
      }
      requestAnimationFrame(step);
    }

    function renderResult(res, instant) {
      var pill = document.getElementById("level-pill");
      pill.textContent = t("level." + res.levelKey);
      pill.className = "level-pill level-" + (res.levelKey === "safe" ? "safe" : (res.levelKey === "warn" || res.levelKey === "link" || res.levelKey === "unsure") ? "warn" : "danger");
      document.getElementById("verdict").innerHTML = t("verdict." + res.levelKey);

      var fb = document.getElementById("flags-block");
      var fl = document.getElementById("flags-list");
      fl.innerHTML = "";
      if (res.flags.length) {
        fb.classList.remove("hidden");
        res.flags.forEach(function (f, i) {
          var li = document.createElement("li");
          li.className = "flag-item" + (instant ? "" : " anim-in");
          if (!instant) li.style.animationDelay = (150 + i * 110) + "ms";
          li.innerHTML = '<div class="flag-title">🚩 ' + t("flag." + f.id + ".t") +
            ' <span style="opacity:.6;font-weight:600">(+' + f.weight + ")</span></div>" +
            '<div class="flag-why">' + t("flag." + f.id + ".w") + "</div>" +
            (f.found && f.found.length ? '<div class="flag-found">' + t("flag.found") + ' ' + f.found.map(function (x) { return '<mark>' + x.replace(/&/g, "&amp;").replace(/</g, "&lt;") + '</mark>'; }).join(' ') + '</div>' : '');
          fl.appendChild(li);
        });
      } else fb.classList.add("hidden");

      var gb = document.getElementById("greens-block");
      var gl = document.getElementById("greens-list");
      gl.innerHTML = "";
      if (res.greens.length) {
        gb.classList.remove("hidden");
        res.greens.forEach(function (g, i) {
          var li = document.createElement("li");
          li.className = "green-item" + (instant ? "" : " anim-in");
          if (!instant) li.style.animationDelay = (150 + i * 90) + "ms";
          li.textContent = "✅ " + t("green." + g);
          gl.appendChild(li);
        });
      } else gb.classList.add("hidden");

      var al = document.getElementById("actions-list");
      al.innerHTML = "";
      res.actionKeys.forEach(function (k, i) {
        var li = document.createElement("li");
        if (!instant) { li.className = "anim-in"; li.style.animationDelay = (300 + i * 100) + "ms"; }
        li.innerHTML = t(k);
        al.appendChild(li);
      });

      result.classList.remove("hidden");
      result.classList.remove("shake-once");
      pill.classList.remove("pulse");
      if (!instant && res.score >= 45) {
        result.classList.add("shake-once");
        pill.classList.add("pulse");
      }
      var unknown = res.levelKey === "link" || res.levelKey === "unsure";
      forceAmber = unknown;
      if (instant) {
        setGauge(unknown ? 50 : res.score);
        document.getElementById("score-num").textContent = unknown ? "?" : String(res.score);
      } else {
        setGauge(0);
        document.getElementById("score-num").textContent = unknown ? "?" : "0";
        setTimeout(function () {
          result.scrollIntoView({ behavior: "smooth", block: "start" });
          setGauge(unknown ? 50 : res.score);
          if (!unknown) countUp(res.score);
        }, 60);
      }
    }

    checkBtn.addEventListener("click", function () {
      lastAnalysis = analyze(input.value);
      renderResult(lastAnalysis, false);
    });

    document.getElementById("again-btn").addEventListener("click", function () {
      result.classList.add("hidden");
      lastAnalysis = null;
      input.value = "";
      syncInput();
      input.focus();
      document.getElementById("check").scrollIntoView({ behavior: "smooth" });
    });

    /* Intro splash (once per session) */
    (function () {
      var intro = document.getElementById("intro");
      if (!intro) return;
      try {
        if (sessionStorage.getItem("earnSafeIntro")) { intro.remove(); return; }
        sessionStorage.setItem("earnSafeIntro", "1");
      } catch (e) { intro.remove(); return; }
      intro.classList.add("play");
      setTimeout(function () {
        intro.classList.add("done");
        setTimeout(function () { intro.remove(); }, 550);
      }, 1350);
    })();

    /* Scroll progress bar */
    var pbar = document.getElementById("progress-bar");
    window.addEventListener("scroll", function () {
      var h = document.documentElement;
      var max = h.scrollHeight - h.clientHeight;
      pbar.style.transform = "scaleX(" + (max > 0 ? (h.scrollTop || window.pageYOffset) / max : 0) + ")";
    }, { passive: true });

    /* Ctrl+Enter quick check */
    input.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && !checkBtn.disabled) checkBtn.click();
    });

    /* Copy report */
    function stripTags(s) { return String(s).replace(/<[^>]+>/g, ""); }
    document.getElementById("copy-report-btn").addEventListener("click", function () {
      if (!lastAnalysis) return;
      var lines = ["Earn Safe - Scam Check Report"];
      lines.push("Score: " + lastAnalysis.score + "/100 - " + stripTags(t("level." + lastAnalysis.levelKey)));
      lastAnalysis.flags.forEach(function (f) { lines.push("FLAG: " + stripTags(t("flag." + f.id + ".t"))); });
      lastAnalysis.greens.forEach(function (g) { lines.push("OK: " + stripTags(t("green." + g))); });
      lines.push("https://earn-safe.embarko.app");
      var txt = lines.join("\n");
      var done = false;
      var finish = function () { if (!done) { done = true; showToast("report.copied"); } };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(finish, finish);
        setTimeout(finish, 1200);
      } else { finish(); }
    });

    /* Stats row (counts computed from the real rule/card data) */
    var statsAnimated = false;
    function renderStats() {
      var row = document.getElementById("stats-row");
      if (!row) return;
      var data = [
        { num: 10, suffix: "", key: "stats.check" },
        { num: RULE_DEFS.length + GREEN_DEFS.length, suffix: "+", key: "stats.signals" },
        { num: CONTENT.en.earn.length, suffix: "", key: "stats.paths" },
        { num: 100, suffix: "%", key: "stats.private" }
      ];
      row.innerHTML = "";
      data.forEach(function (s) {
        var d = document.createElement("div");
        d.className = "stat";
        var n = document.createElement("div");
        n.className = "num";
        n.setAttribute("data-target", s.num);
        n.setAttribute("data-suffix", s.suffix);
        n.textContent = (statsAnimated ? s.num : "0") + s.suffix;
        var l = document.createElement("div");
        l.className = "lbl";
        l.textContent = t(s.key);
        d.appendChild(n); d.appendChild(l);
        row.appendChild(d);
      });
    }
    function animateStats() {
      if (statsAnimated) return;
      statsAnimated = true;
      document.querySelectorAll("#stats-row .num").forEach(function (el) {
        var target = parseInt(el.getAttribute("data-target"), 10);
        var suffix = el.getAttribute("data-suffix");
        var start = null, dur = 1100;
        function step(ts) {
          if (!start) start = ts;
          var p = Math.min((ts - start) / dur, 1);
          var eased = 1 - Math.pow(1 - p, 3);
          el.textContent = Math.round(target * eased) + suffix;
          if (p < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
      });
    }
    renderStats();
    setTimeout(animateStats, 500);

    /* Scrollspy */
    (function () {
      if (!("IntersectionObserver" in window)) return;
      var links = {};
      document.querySelectorAll(".navlinks a").forEach(function (a) {
        links[a.getAttribute("href").slice(1)] = a;
      });
      var spy = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting && links[en.target.id]) {
            document.querySelectorAll(".navlinks a").forEach(function (a) { a.classList.remove("active"); });
            links[en.target.id].classList.add("active");
          }
        });
      }, { rootMargin: "-35% 0px -55% 0px" });
      ["check", "earn", "rules", "faq"].forEach(function (id) {
        var s = document.getElementById(id);
        if (s) spy.observe(s);
      });
    })();

    /* Back to top */
    var toTop = document.getElementById("to-top");
    window.addEventListener("scroll", function () {
      var y = document.documentElement.scrollTop || window.pageYOffset;
      toTop.classList.toggle("show", y > 600);
    }, { passive: true });
    toTop.addEventListener("click", function () {
      window.scrollTo({ top: 0, behavior: "smooth" });
    });

    /* Orb parallax (desktop pointers only) */
    (function () {
      if (!window.matchMedia) return;
      if (!matchMedia("(pointer:fine)").matches) return;
      if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      var hero = document.querySelector(".hero");
      var orbs = document.querySelectorAll(".orb");
      hero.addEventListener("pointermove", function (e) {
        var r = hero.getBoundingClientRect();
        var x = (e.clientX - r.left) / r.width - 0.5;
        var y = (e.clientY - r.top) / r.height - 0.5;
        orbs.forEach(function (o, i) {
          var f = (i + 1) * 9;
          o.style.translate = (x * f) + "px " + (y * f) + "px";
        });
      });
    })();

    /* Reveal on scroll (fallback: show everything if IO is missing) */
    if ("IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
        });
      }, { threshold: 0.08 });
      document.querySelectorAll(".reveal").forEach(function (el) { io.observe(el); });
    } else {
      document.querySelectorAll(".reveal").forEach(function (el) { el.classList.add("in"); });
    }

    /* Initial render */
    applyStatic();
    renderChips();
    renderEarn();
    renderRules();
    renderFAQ();
  });
}
