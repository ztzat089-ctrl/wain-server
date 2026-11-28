# خادم وين - المرحلة 1 (Vercel + Neon، مجاني بدون بطاقة)

1. ارفع هذي الملفات على مستودع GitHub (استبدل القديمة): package.json و server.js و vercel.json و README_AR.md ومجلد api (فيه index.js).
2. في vercel.com سجّل بحساب GitHub ← Add New ← Project ← اختر المستودع.
3. في Environment Variables أضف: DATABASE_URL (رابط Neon) و JWT_SECRET (نص عشوائي طويل).
4. Deploy، وبعدها افتح العنوان: لازم يطلع {"ok":true,...}
