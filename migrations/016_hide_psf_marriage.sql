-- Hide two analysis axes for everyone: «عيادة نايوش للتحليل النفسي 360» (psf) and «زواج أكثر وعيًا» (marriage).
-- Hidden only — code and data stay; the super admin can show them again from الإعدادات ← إظهار وإخفاء الأيقونات.
UPDATE settings SET value = json_set(value, '$.modules.psf', json('false'), '$.modules.marriage', json('false')) WHERE key = 'cfg' AND json_valid(value);
