-- «نايوش هوب» is no longer a page inside the system: its wallet tab is now the page «المحفظة والنقاط».
-- Trained answers whose button opened the old page follow it.
UPDATE qa_entries SET link = 'wallet' WHERE link = 'hub';
