CREATE TABLE IF NOT EXISTS visits (
 subject TEXT NOT NULL,
 issued INTEGER NOT NULL,
 observed INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('allowed','denied')),
 PRIMARY KEY(subject,issued)
);
CREATE INDEX IF NOT EXISTS visits_time ON visits(observed);
CREATE TABLE IF NOT EXISTS workspace (
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL,
 sealed TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
 id INTEGER PRIMARY KEY, observed INTEGER NOT NULL, action TEXT NOT NULL
);
