> **v1.2.0 enhancements beyond the blueprint (2026-12-13):** built-in
> PCAP/PCAPNG analyzer (Ethernet/IP/TCP/UDP/DNS/HTTP/TLS SNI,
> conversations, credentials, flags, transferred files); ELF/PE reverse
> lab (sections, imports/exports, symbols, protections, strings,
> function-fingerprint comparison, tool templates); pwn lab (cyclic,
> ROP gadgets, XOR shellcode encoder, format-string helper, libc leak
> calculator); confirmed same-origin web crawler with JavaScript
> endpoint extraction, authenticated comparison, and OpenAPI/GraphQL
> analysis; password lab (policy, mutations, hashcat rules, usernames,
> Markov generation); MT19937 cloning, LCG recovery, ECC small-subgroup
> laboratory and timing analysis; offline Dockerfile/Kubernetes/
> Terraform/AWS audit; IPA autopsy (plist, entitlements, URL schemes,
> Mach-O, secrets); printable HTML professional report with severity
> SVG and MITRE/CWE mapping; global search with masked loot, encrypted
> full backup/restore with integrity verification, and keyboard
> shortcuts. Formal English, open source, local-first.
>
> **v1.1.0 enhancements beyond the blueprint (2026-12-13):** stego lab
> (built-in PNG/BMP LSB extraction, channel statistics, WAV waveform/
> spectrogram SVG, DTMF and Morse detection, steghide/zsteg commands);
> advanced forensics (Volatility 3/YARA/capa/FLOSS detection, templates
> and output parsers, IOC extraction, unified text/CSV/EVTX timeline);
> firmware lab (signature scan, archive inventory, extraction and QEMU
> plans, UART/JTAG notes); advanced crypto (RSA Wiener/Hastad/batch
> GCD/Franklin-Reiter, local AES padding-oracle attack, ECB cut-and-
> paste and CBC bit-flipping laboratories, MD5/SHA-1 length extension);
> MITRE ATT&CK + CWE mapping for checklists, playbooks, findings and
> writeups; SM-2 flashcards; personal snippet library with safe-gate
> execution rules; OCR via tesseract through the safe gate; and
> Shodan/Censys lookups on explicit confirmed request with encrypted
> keys and redacted output. Formal English, open source, local-first.
>
> **v1.0.0 completed (2026-12-13):** the remaining blueprint items are
> built and tested — parallel specialist AI agents (web/AD/forensics/
> crypto/APK) with a critic classifying findings as confirmed/lead/
> false-positive, consent-gated context, encrypted provider key,
> offline rule-based fallback and proposals-only approval gates;
> drag-and-drop solver recipe editor (palette, reorder, remove, inline
> arguments, JSON synchronised, CLI unchanged); full interactive
> attack graph (target/services/findings/credentials/flags/pivots,
> masked secrets, JSON/SVG export); credential-reuse matrix
> (confirmation, hard cap, minimum delay, lockout warning, masked
> commands, recorded attempts, successes linked into the graph) with
> username/password profiling generators; and deeper APK automation
> (emulator/device orchestration plans, uiautomator parsing with
> suggested taps, logcat and Frida memory-string analysis, data
> extraction plans, confirmed device steps through the safe gate).
> A defect found in final review — the v0.3.0 interface sections were
> embedded in the login page, leaving those tabs broken after sign-in
> — was fixed and covered by a regression test. Item-by-item audit:
> the core blueprint is complete. Superseded by later decisions:
> Arabic-first UI (now fully English, formal), Rust/Tauri (now Python
> core with a local web interface), AppImage (Debian package and
> source), and code hiding (open source; protection covers data and
> the local interface). Honest remainder as enhancements: some
> advanced techniques exist as checklists/templates rather than
> dedicated automated modules (spectrogram/LSB, Volatility/YARA,
> firmware emulation, padding-oracle/advanced RSA, MITRE/CWE mapping
> and flashcards), no dedicated snippet library beyond recipes/loot,
> no OCR, no Shodan/Censys API beyond reference links, and APK
> automation requires confirmed steps rather than running unattended.
>
> **Final language decision (2026-12-13):** Djn Phantom ships fully in English - LTR UI, CLI, README, checklists and reports. This blueprint is kept as-is for history; the product itself has no Arabic UI. Tone: formal, professional English throughout; no jokes, slogans, or emoji inside the tool.
>
> **v0.3.0 completed (2026-12-13):** team LAN mode (passphrase-encrypted,
> HMAC-authenticated sync with presence, locks, last-writer merge and a
> conflict log), training mode (12 graded challenges, hash-verified flags,
> XP, badges, skill tree, daily challenge), dynamic APK lab (tool
> detection, Frida/objection templates, repack plan, manifest patching),
> HTTP lab (confirmed repeater, history, response diff, HAR import,
> metadata blocking), OSINT module (dorks, username links, reference
> links, DNS, EXIF GPS), AI hint ladder (OpenAI-compatible, encrypted
> key, offline fallback, consent-gated context), signed plugins
> (HMAC/Ed25519, declared permissions, isolated execution, signed
> example), network map (nmap XML to SVG/JSON), solver recipes (ordered
> chains with trace, save/share JSON), and beginner/pro modes with
> glossary and guided steps. Remaining from this blueprint: parallel
> specialist AI agents with a critic, drag-and-drop recipe editing
> (chains are currently built as ordered JSON steps), a visual attack
> graph, credential-reuse matrix automation, and deeper dynamic APK
> automation (emulator orchestration, automated UI exploration).
>
> **v0.2.0 completed (2026-12-13):** CTFd integration (encrypted token, import, scoreboard, flag submission), competition mode, challenge packs (optional passphrase encryption), safe allowlisted terminal with Ctrl+K command palette, hex viewer/editor + binary diff + entropy profile, hash-cracking job manager, sandboxed execution (bubblewrap/firejail), seen-this-before similarity memory, advanced playbooks (privilege escalation, pivoting, AD/ADCS, wireless, cloud/containers, forensics/stego, reverse/pwn), and a local OOB callback listener. Remaining from this blueprint: team LAN mode, dynamic APK analysis (Frida/emulator/repack), training mode and skill tree, AI hints/agents, signed plugins, HTTP repeater, OSINT module, network map, drag-and-drop solver recipes, beginner/pro modes.

# Djn Phantom — دجن فانتوم
## CTF Cockpit for Kali Linux

**الفكرة:** ليست أداة هجوم جديدة، بل قمرة قيادة عربية أولاً لإدارة تحديات CTF من أول ثانية حتى الـ writeup. تسحب ملفاً أو رابطاً أو IP، فتتعرف الأداة على نوع التحدي، تقترح مسار الحل، تشغّل فحوصات آمنة بأدوات كالي المثبتة، وتوثّق كل خطوة.

**الشعار:** No name. No face. Just flags. 🕷️

## لماذا تختلف؟
- عربي RTL أولاً مع إنجليزي كامل، بينما أغلب أدوات CTF إنجليزية ومبعثرة.
- كل تحدي في مساحة واحدة: ملفات، ملاحظات، أوامر، أدلة، مؤقّت، نقاط، وعلم.
- فرز تلقائي في أول 60 ثانية بدل البدء من الصفر كل مرة.
- توثيق تلقائي يتحول إلى writeup عربي/إنجليزي.
- محلي بالكامل: لا حساب، لا سحابة، يعمل دون إنترنت.

## الوحدات

### 1) مساحة التحدي Challenge Workspace
- إنشاء تحدي: الاسم، التصنيف، النقاط، صيغة العلم (regex)، رابط/هدف، ملفات.
- حالات: لم يبدأ / جارٍ / عالق / تم الحل. مؤقّت ومحاولات علم.
- ملاحظات Markdown، لقطات، وسجل زمني تلقائي لكل إجراء.
- كشف العلم تلقائياً في أي مخرجات تطابق صيغة العلم.

### 2) الفرز السريع Magic Triage
اسحب ملفاً فيُفحص فوراً:
- نوع الملف الحقيقي وبصمات MD5/SHA1/SHA256 وحجمه وإنتروبيته.
- strings مثيرة، عناوين وروابط وأعلام محتملة.
- بيانات وصفية EXIF، ملفات مضمّنة (binwalk)، أرشيفات محمية.
- اقتراح تصنيف ومسار حل مع أزرار تشغيل مباشرة.

### 3) مختبر التشفير والترميز Crypto & Encoding Lab
- كاشف ترميز متسلسل: Base64/Hex/ROT/Caesar/XOR/Base32/URL... يفك الطبقات تلقائياً ويعرض السلسلة.
- تعريف الهاش وتجهيز أوامر john/hashcat بقوالب جاهزة.
- مساعد RSA: n/e/c، الأس الصغير، القاسم المشترك، تحليل العوامل.
- XOR بمفتاح مفرد/متكرر، Vigenère، وعمليات AES الشائعة.

### 4) مختبر الويب Web Lab
- فاحص JWT وفكّه وتعديله، محرر كوكيز وهيدرز.
- قوائم فحص عربية: IDOR، SQLi، XSS، SSRF، LFI، رفع ملفات، تجاوز مصادقة.
- تجهيز أوامر ffuf/gobuster/sqlmap بإعدادات آمنة قابلة للتعديل.
- عارض مصدر الصفحة والتعليقات والملفات المخفية الشائعة.

### 5) مختبر الأدلة الجنائية والستيجو Forensics & Stego
- ملخص PCAP عبر tshark: بروتوكولات، محادثات، ملفات مستخرجة.
- صور: EXIF، LSB، قنوات ألوان، steghide/zsteg عند توفرها.
- صوت: موجة وطيف ترددي spectrogram داخل الأداة.
- خط زمني للسجلات والبحث عن IOCs وأعلام.

### 6) مختبر العكس والاستغلال Reverse & Pwn
- checksec، strings، رموز ودوال، تشغيل Ghidra/radare2 إن وُجدا.
- مولّد نمط cyclic وحساب offset، بحث ROP gadgets.
- قالب pwntools جاهز حسب معمارية الملف وحماياته.

### 7) مكتبة كالي Kali Arsenal
- اكتشاف الأدوات المثبتة وحالتها، وتثبيت الناقص من apt بعد تأكيد المستخدم.
- أوراق غش عربية لكل تصنيف مع أوامر قابلة للنسخ والتشغيل.
- لا تنفيذ صامت: كل أمر يظهر قبل تشغيله مع مخرجاته في السجل.

### 8) تلميحات متدرجة Hint Ladder (اختياري)
- مستويات: اتجاه عام ← تقنية محددة ← خطوة عملية، دون حرق الحل.
- يعمل بمفتاح المستخدم الخاص أو نموذج محلي، ولا يرسل ملفات دون موافقة صريحة.

### 9) الـ Writeup التلقائي
- من السجل الزمني والملاحظات والأدلة: مسودة Markdown عربية/إنجليزية.
- إخفاء تلقائي للأسرار مع إبقاء العلم اختيارياً.

## النسخة الأولى MVP
1. مساحة تحديات كاملة مع كشف العلم والمؤقّت والملاحظات.
2. فرز سريع للملفات.
3. مختبر ترميز وتشفير (فك متسلسل + هاش + XOR + RSA أساسي).
4. مكتبة أدوات كالي واكتشاف المثبت منها.
5. توليد writeup.
ثم: ويب، فورنزكس/ستيجو، ريفرس/بون، تلميحات، وضع فريق.

## التقنية المقترحة
- نواة Rust + واجهة Tauri (خفيفة، سريعة، صعبة الهندسة العكسية نسبياً).
- CLI بنفس النواة للأتمتة.
- SQLite محلي، حزمة .deb لكالي + AppImage لباقي التوزيعات.
- ثيم داكن مرعب/مجهول: أسود، بنفسجي، أخضر سمّي خفيف. عربي RTL افتراضياً.

## حدود أمان مدمجة
- أهداف الشبكة لا تُفحص إلا داخل تحدي أنشأه المستخدم بنفسه.
- معدلات طلبات محافظة افتراضياً، وكل أمر ظاهر قبل التنفيذ.
- لا رفع لأي بيانات خارج الجهاز دون موافقة صريحة.

---

# إضافات معتمدة — 2026-12-13

اعتمد زياد المخطط كاملاً وطلب الإضافة عليه قبل البناء. الإضافات مرتبة على طبقات حتى لا تتضخم النسخة الأولى.

## طبقة النسخة الأولى+ (تدخل الإطلاق الأول)
1. **وضع منافسة:** عدّاد لنهاية المسابقة، ترتيب التحديات بالأولوية (نقاط/وقت/قرب الحل)، وضع تركيز، وحفظ تلقائي مستمر.
2. **خزنة أعلام مشفرة:** كل علم ومحاولات تسليمه ووقتها، ومنع تسليم نفس العلم مرتين بالخطأ.
3. **تكامل CTFd:** استيراد التحديات ولوحة النقاط وتسليم العلم من داخل الأداة برمز المستخدم، يُحفظ في خزنة النظام لا في ملفات عادية.
4. **ترمينال مدمج:** جلسات مسجلة قابلة للبحث والإعادة، ولوحة أوامر Ctrl+K تبحث بالعربي في كل الأدوات وأوراق الغش.
5. **محلّل ملفات أعمق:** محرر Hex مدمج، رسم إنتروبيا، نحت ملفات مضمّنة، ومقارنة ثنائية Binary Diff.
6. **مدير كسر الهاش:** قوائم كلمات (rockyou وغيرها)، طابور مهام john/hashcat مع تقدم واستئناف بعد الإغلاق.
7. **تنفيذ آمن للملفات المجهولة:** تشغيل داخل عزل bubblewrap/firejail دون شبكة افتراضياً، وتحذير صريح قبل أي تشغيل كـ root.
8. **ذاكرة «شفت ده قبل كده»:** بحث في تحدياتك السابقة بالبصمة والتقنية والوسوم، فيقترح الحلول والـ writeups المشابهة.
9. **مكتبة شخصية:** payloads وسكربتات ومقتطفاتك الخاصة قابلة للبحث والتشغيل من أي تحدي.
10. **حزم تحديات:** تصدير/استيراد تحدي كامل بملفاته وملاحظاته في ملف واحد مشفر اختيارياً، ونسخ احتياطي تلقائي.

## طبقة 1.1
- **وضع فريق عبر الشبكة المحلية:** مزامنة مشفرة بين أجهزة الفريق، من يعمل على ماذا، قفل تحدي لمنع التكرار، ملاحظات وأعلام مشتركة، ودمج عند عودة الاتصال. لا خادم سحابي.
- **مختبر HTTP:** مكرّر طلبات Repeater وسجل طلبات واستيراد HAR وفحص أساسي متدرج، بجانب أدوات الويب.
- **وحدة أندرويد:** فك APK وعرض الـ manifest والصلاحيات والنصوص وربط jadx/apktool إن توفرا.
- **وحدة OSINT:** بيانات وصفية وخريطة، DNS/whois، وروابط بحث عكسي للصور وأسماء المستخدمين.
- **فكّاكات إضافية:** QR/باركود، مورس، نغمات DTMF من الصوت، وملفات Git وأسرارها وطبقات صور Docker.
- **خريطة شبكة بصرية:** نتائج nmap مرسومة: أجهزة وخدمات ومنافذ وعلاقاتها بالتحدي.

## طبقة 2.0
- **وضع تدريب عربي:** تحديات تدريبية متدرجة داخل الأداة، شجرة مهارات، نقاط وشارات، وتحدٍّ يومي — للتعلم دون مسابقات.
- **وصفات حل قابلة للبناء:** سلاسل عمليات بالسحب والإفلات (فك ترميز ← استخراج ← بحث عن علم) تُحفظ وتُشارك كقوالب.
- **مساعد ذكاء اصطناعي أعمق:** شرح المخرجات والأخطاء بالعربي واقتراح الخطوة التالية من الأدلة، بمفتاح المستخدم أو نموذج محلي، وبموافقة صريحة قبل إرسال أي شيء.
- **نظام إضافات موقّعة:** وحدات مجتمع بصلاحيات معلنة وعزل، لا تعمل إلا بعد موافقة المستخدم.
- **وضع مبتدئ/محترف:** شرح مصطلحات عربي وخطوات موجهة للمبتدئ، وواجهة مكثفة للمحترف.

## مبادئ لا تتغير
- عربي RTL أولاً، محلي، لا حساب ولا سحابة ولا إعلانات ولا تتبع.
- كل أمر شبكي أو مدمّر يظهر قبل تنفيذه؛ معدلات محافظة افتراضياً.
- الأسرار والرموز في خزنة النظام، والأعلام في خزنة مشفرة.
- خفيف على الأجهزة الضعيفة، واختصارات لوحة مفاتيح لكل شيء مهم.

---

# توسعة اختراق الأهداف — أسلوب Hack The Box

طلب زياد تقنيات أكثر قبل البناء، خصوصاً اختراق الويب والأهداف التي تعطيك IP فقط وتتركك تتعامل. هذه التوسعة تصبح قلب المنتج لا إضافة جانبية.

## من IP واحد إلى خطة كاملة
- إدخال الهدف IP أو اسم مضيف فقط، مع فحص اتصال VPN (واجهة tun0 وعنوانك عليها) وتنبيه إن لم تكن متصلاً.
- اقتراح إضافة الاسم إلى `/etc/hosts` بعد تأكيد المستخدم، وتحديثه عند اكتشاف vhosts جديدة.
- خط استطلاع متدرج قابل للإيقاف والاستئناف: منافذ سريعة ← كل TCP ← أهم UDP ← إصدارات الخدمات ← سكربتات آمنة ← بصمة نظام التشغيل.
- مستويات أتمتة: يدوي / مساعد يقترح وينفذ بعد تأكيد / استطلاع تلقائي آمن داخل الهدف المقفل فقط، مع زر إيقاف فوري ومعدلات محافظة.
- خريطة هجوم بصرية: الهدف ← الخدمات ← الثغرات ← بيانات الدخول ← علم المستخدم ← علم الجذر ← محاور داخلية.

## كتيّبات خدمات تلقائية Service Playbooks
عند اكتشاف منفذ تظهر قائمة فحص خاصة به بأوامر جاهزة تُعرض قبل التنفيذ وتُحلَّل مخرجاتها:
- FTP: دخول مجهول وملفات قابلة للكتابة. SSH: البانر وطرق المصادقة.
- DNS: نقل منطقة AXFR وسجلات. SMTP: تعداد مستخدمين.
- SMB: جلسة فارغة، مشاركات، تعداد مستخدمين وسياسة كلمات مرور.
- LDAP/Kerberos/AD: بحث مجهول، AS-REP roast وKerberoast بقوالب impacket، وتجميع BloodHound إرشادياً.
- قواعد بيانات وRedis وWinRM وRDP وSNMP وNFS: فحوصات إعدادات خاطئة ودخول افتراضي.
- كل نتيجة تُستخرج تلقائياً إلى الغنائم: مستخدمون، كلمات مرور، هاشات، مفاتيح، أعلام، نطاقات.

## مختبر ويب عميق
- زحف الموقع: robots وsitemap وتعليقات المصدر وروابط JavaScript ونقاط API المخفية.
- اكتشاف vhosts ونطاقات فرعية ودلائل وملفات وامتدادات بـ ffuf وقوائم SecLists المكتشفة تلقائياً.
- بصمة تقنيات وإصدارات، شهادات TLS وأسماؤها البديلة، كشف WAF، وهيدرز أمان وكوكيز وCORS وCSP.
- اكتشاف معاملات واختبار انعكاسها، وقوالب جاهزة: SQLi وXSS وSSTI وXXE وSSRF وLFI/اجتياز مسارات ورفع ملفات وOpen Redirect وIDOR/BOLA.
- واجهات API: Swagger/OpenAPI وGraphQL وفحص ترخيص على مستوى الكائن والوظيفة.
- JWT: فك وتعديل، alg=none، وكسر سر ضعيف بقائمة كلمات. OAuth وجلسات وكوكيز: قوائم فحص موجهة.
- بيانات دخول افتراضية وpassword spraying مضبوط المعدل مع تحذير قفل الحسابات، داخل هدف التحدي فقط.
- لقطات شاشة للخدمات الويب، وفتح الـ vhosts في المتصفح، وتصدير الطلبات.

## الغنائم وبيانات الدخول Loot & Creds
- خزنة واحدة: مستخدمون وكلمات مرور وهاشات وتذاكر Kerberos ومفاتيح SSH وأعلام، مع مصدر كل عنصر.
- مصفوفة إعادة استخدام: جرّب بيانات الدخول المكتشفة على SSH وFTP وSMB وWinRM وتسجيل دخول الويب، بعد تأكيد وبمعدل آمن.
- كسر هاش مدمج وpass-the-hash بقوالب جاهزة، وربط كل نجاح بخريطة الهجوم.

## تصعيد الصلاحيات والمحاور
- كتيّب Linux: sudo وSUID وcapabilities وcron ومسارات قابلة للكتابة ومجموعات خطرة ونواة، مع رفع linPEAS عبر خادم نقل محلي وتحليل مخرجاته وتظليل المهم.
- كتيّب Windows: امتيازات التوكن، خدمات ومسارات غير مقتبسة، AlwaysInstallElevated، مهام مجدولة، وسجل، مع winPEAS وتحليله.
- مولّد reverse shells بلغات متعددة يملأ عنوان tun0 والمنفذ تلقائياً، ومدير مستمعين nc/pwncat، وقوالب msfvenom.
- نقل ملفات للهدف: خادم HTTP محلي وSMB وbase64 مقسّم، بأوامر نسخ جاهزة للطرفين.
- محاور Pivoting: قوالب chisel وligolo-ng، مولّد proxychains، ومدير تحويل منافذ ومسارات للشبكات الداخلية.

## بحث الاستغلال
- تكامل searchsploit محلي وربط إصدار الخدمة بثغرات معروفة وCVE.
- قوالب nuclei مختارة حسب التقنية المكتشفة، لا فحصاً أعمى شاملاً.
- ذاكرة مشابهات: أهداف سابقة بنفس الخدمة/الإصدار وما نجح معها.

## خصوصيات منصات التدريب
- ملف لكل جهاز: نظام، صعوبة، حالة VPN، أعلام مستخدم/جذر، تقييم، وأجهزة مشابهة.
- تتبع user.txt وroot.txt منفصلين، وتوليد writeup للجهاز من خريطة الهجوم والسجل.

## حدود
- لا فحص إلا للهدف الذي أنشأه المستخدم في تحديه؛ قفل نطاق صارم ومعدلات محافظة وزر إيقاف.
- الأوامر الهجومية تُعرض قبل التنفيذ في الوضع المساعد، ولا شيء يعمل كـ root دون تحذير صريح.

---

# توسعة تقنيات متقدمة

## ويب متقدم
- خادم استقبال OOB خاص بك (DNS/HTTP) لالتقاط Blind XSS وXXE وSSRF داخل المعمل، مع مولّد payloads وسجل وصولات.
- قوائم فحص: HTTP Request Smuggling، تسميم/خداع الكاش، Race Conditions، Prototype Pollution، حقن Host Header وتسميم إعادة تعيين كلمة المرور.
- مصادقة: تجاوز 2FA، تثبيت جلسة، SAML، OAuth أخطاء إعادة توجيه، وGraphQL batching وتجاوز حدود.
- حقن متقدم: NoSQL وLDAP وXPath وCRLF وتلوث معاملات وMass Assignment ومنطق أعمال (سعر/كمية سالبة، إعادة كوبون).
- ملفات: رفع polyglot، Zip Slip، ملفات مكشوفة `.git`/`.env`/نسخ احتياطية/source maps، وأسرار في JavaScript.
- SSRF نحو بيانات السحابة الوصفية، واستيلاء نطاقات فرعية معلّقة ببصمات خدمات معروفة، وWebSocket فحص رسائل وترخيص.

## Active Directory متقدم
- قوائم ADCS من ESC1 حتى ESC15 بقوالب certipy، وتفويض Kerberos بأنواعه وRBCD، ومسارات ACL من BloodHound.
- ترحيل NTLM وقوالب Responder وإكراه مصادقة (PetitPotam/PrinterBug) كقوائم فحص معملية.
- LAPS وgMSA وسياسة كلمات المرور وتقويم رشّ آمن، وTimeroast، وملاحظات DCSync والتذاكر داخل المعمل فقط.

## شبكات داخلية ولاسلكي
- IPv6 وLLMNR/NBT-NS poisoning قوالب معملية، SNMP وIPMI وطابعات وأجهزة IoT.
- لاسلكي: فحص وضع المراقبة، التقاط WPA/PMKID وكسره، WPS، وبلوتوث BLE، مع تحذيرات قانونية/معملية واضحة.

## سحابة وحاويات
- بيانات وصفية AWS/Azure/GCP، تعداد IAM وحاويات تخزين، وفحص إعدادات خاطئة.
- هروب Docker وقدرات خطرة، Kubernetes: توكن حساب خدمة وkubelet وetcd وأسرار بيئة وطبقات صور.

## موبايل وبيناري وبرمجيات ثابتة
- أندرويد: مكونات مصدّرة وروابط عميقة وتخزين غير آمن وقوالب Frida/objection وتجاوز SSL pinning في المعمل.
- Firmware: استخراج binwalk ومحاكاة QEMU وملاحظات UART/JTAG.
- بيناري: Ghidra headless وسكربتات، angr، تجهيز AFL fuzzing وفرز انهيارات، one_gadget وحاسبة تسريب libc وتصور heap.

## تشفير متقدم
- Padding Oracle وECB cut-and-paste وCBC bit-flipping وتمديد طول الهاش.
- RSA: Wiener وHåstad وFranklin-Reiter وعوامل مشتركة، وECC منحنيات غير صالحة، واستعادة حالة Mersenne Twister.

## فورنزكس واستجابة
- ذاكرة Volatility، سجل ويندوز وEVTX، تاريخ متصفح وترويسات بريد واستعادة محذوف وخط زمني موحد.
- فرز برمجيات خبيثة: YARA وcapa وFLOSS وبصمات، داخل عزل دائماً.

## استخبارات مفتوحة
- شهادات Certificate Transparency وأرشيف Wayback ومولّد Google Dorks وأسرار Git بـ gitleaks/trufflehog.
- تكامل Shodan/Censys بمفتاح المستخدم فقط، وبحث أسماء مستخدمين ونطاقات.

## ذكاء الأداة نفسها
- موصي خطوة تالية يرتب الإجراءات حسب قوة الدليل والوقت والمخاطرة، ومنع تكرار أوامر بلا فائدة.
- توليد قوائم كلمات من كلمات الهدف وأسماء مستخدمين من الأسماء الحقيقية وملف كلمات مرور مخصص.
- استخراج مخصص بـ regex وOCR للقطات وترجمة وتلخيص مخرجات طويلة بالعربي.
- وكلاء متخصصون متوازون (ويب/AD/فورنزكس) ببوابات موافقة، وناقد يتحقق من الإيجابيات الكاذبة قبل اعتماد أي نتيجة.
- ربط كل تقنية بـ MITRE ATT&CK وCWE مع إصلاح مقترح بالعربي، وبطاقات مراجعة من أخطائك للتعلم المتباعد.

---

# قسم APK — النسف الكامل APK Autopsy

طلب زياد: عند رفع ملف APK تنسفه الأداة حرفياً من أوله لآخره وتُخرج كل شيء. زر واحد «انسف الـ APK» يشغّل خطاً متدرجاً قابلاً للإيقاف والاستئناف، مع كشف أدوات jadx وapktool وaapt2 وapksigner وadb وFrida وتثبيت الناقص بعد تأكيد.

## 1) الهوية والتوقيع
- بصمات MD5/SHA1/SHA256 وحجم وبنية ZIP وعدد ملفات DEX ومكتبات Native ومعمارياتها.
- مخططات التوقيع v1/v2/v3/v4 وشهادة الموقّع وبصمتها وتاريخها، وكشف شهادة debug.
- كشف إطار البناء: Native أو Flutter أو React Native/Hermes أو Xamarin أو Unity/IL2CPP، وتوجيه التحليل حسبه.

## 2) المانيفست وسطح الهجوم
- فك AndroidManifest كاملاً: الحزمة والإصدار وmin/target SDK والصلاحيات وخطورتها والصلاحيات المخصصة.
- كل المكونات: Activities وServices وReceivers وProviders، والمصدَّر منها بلا حماية، وIntent Filters والروابط العميقة App Links.
- أعلام خطرة: debuggable وallowBackup وcleartext traffic وإعدادات أمان الشبكة وextractNativeLibs.
- قوائم فحص: اختطاف مهام StrandHogg، حقن Intent، PendingIntent قابل للتعديل، مزوّد محتوى واجتياز مسارات، نقر مخادع Overlay.

## 3) الكود والموارد
- فك تجميع jadx إلى Java/Kotlin وapktool إلى Smali وموارد، مع متصفح كود قابل للبحث داخل الأداة.
- جرد كامل: assets وraw ومكتبات وملفات إعداد JSON/XML وقواعد SQLite ومخططاتها وشهادات ومخازن مفاتيح مضمّنة.
- استخراج تلقائي: روابط ونقاط API ونطاقات وعناوين IP وبريد ومفاتيح وسرّيات وتوكنات بـ regex وإنتروبيا، وبيانات دخول مكتوبة في الكود، وإعدادات Firebase والسحابة.
- تحليل ممارسات خطرة: تشفير ECB وهاش ضعيف وعشوائية غير آمنة وWebView وواجهات JavaScript وتجاوز تحقق SSL وHostnameVerifier متساهل وتثبيت شهادات.
- كشف حمايات: كشف Root ومحاكي وتصحيح، تعتيم Obfuscation وحزم Packers، تحميل كود ديناميكي DexClassLoader وانعكاس Reflection واستدعاءات Native/JNI.

## 4) المكتبات الأصلية Native
- لكل ملف .so: نصوص ورموز ودوال مصدّرة وفحص حمايات وربط Ghidra/radare2، وكشف مكافحة تصحيح وأسرار مضمّنة.

## 5) الخصوصية والتتبع
- جرد SDKs: Firebase وإعلانات وتحليلات وشبكات اجتماعية، وربط كل صلاحية بمن يستخدمها، ومؤشرات جمع بيانات.

## 6) تحليل ديناميكي في معزل
- تثبيت على محاكي أو جهاز المستخدم فقط عبر adb، بلا تنفيذ على الجهاز المضيف وشبكة معزولة افتراضياً.
- التقاط logcat وصلاحيات وقت التشغيل ولقطات واستكشاف واجهة آلي وخريطة شاشات.
- اعتراض شبكة ببروكسي وشهادة، وقوالب Frida/objection: تجاوز تثبيت SSL وكشف Root، وخطافات تشفير تُظهر المفاتيح والنص الصريح.
- استخراج بيانات التطبيق من صندوقه عند الإمكان: SharedPreferences وقواعد SQLite وملفات، ومقارنة نظام الملفات قبل/بعد.
- اختبار مكونات مصدّرة وروابط عميقة بإرسال Intents موجهة، وتفريغ نصوص من الذاكرة.

## 7) مختبر إعادة الحزم Repack Lab
- تعديلات موجهة: تفعيل debuggable، تعديل إعداد أمان الشبكة، نقاط ترقيع Smali مقترحة.
- إعادة بناء ومحاذاة zipalign وتوقيع بمفتاح المستخدم وتثبيت على محاكيه/جهازه فقط.

## 8) المخرجات
- تقرير تشريح عربي HTML/PDF/Markdown مرتب بـ OWASP MASVS: كل نتيجة بخطورتها ودليلها (ملف وكلاس وسطر).
- رسم علاقات: مكونات ونقاط API وأسرار وصلاحيات. قائمة IOCs وقواعد YARA مولّدة.
- تصدير المشروع المفكوك كاملاً، ومقارنة نسختين APK: صلاحيات ونقاط اتصال وكود وشهادة تغيّرت.
- بحث بصمة خارجي اختياري بمفتاح المستخدم، ولا رفع للملف لأي خدمة دون موافقة صريحة. خيار تنقيح الأسرار في التقرير.
