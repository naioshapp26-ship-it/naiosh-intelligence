-- «نماذج من التقارير» in the report's other formats: Excel, smart dashboard (HTML, served sandboxed) and the Power BI package.
UPDATE report_samples SET sort = sort + 3 WHERE sort > 1;
INSERT INTO report_samples (title, axis, description, builtin, sort) VALUES
  ('التقرير بصيغة Excel', 'تحليل البيانات', 'نفس تقرير التحليل الشامل كملف Excel: كل قسم في ورقة مستقلة بجداول مرتبة وأرقام قابلة للحساب، مع شرح «ماذا يقيس» لكل عمود.', 'analysis-report.xlsx', 2),
  ('اللوحة الذكية', 'تحليل البيانات', 'لوحة تفاعلية بهوية نايوش: بطاقات المؤشرات، الاتجاه مع التوقع ونطاق الثقة، ترتيب الوحدات (اضغط على وحدة لعرض اتجاهها)، العوامل المرتبطة، المخاطر، والبدائل — غامقة مع زر للوضع الفاتح، وتعمل دون إنترنت.', 'smart-dashboard.html', 3),
  ('حزمة Power BI', 'تحليل البيانات', 'ملف مضغوط جاهز للاستيراد في Power BI: جداول Excel مهيأة للنمذجة (البيانات، السلسلة الزمنية، المؤشرات، الوحدات، التوقعات، المخاطر…) + ثيم نايوش + خطوات الاستيراد بالعربي.', 'powerbi-package.zip', 4);
