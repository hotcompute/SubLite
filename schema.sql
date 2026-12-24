CREATE TABLE IF NOT EXISTS visits (
 subject TEXT NOT NULL,
 issued INTEGER NOT NULL,
 observed INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('allowed','denied')),
 PRIMARY KEY(subject,issued)
);
CREATE INDEX IF NOT EXISTS visits_time ON visits(observed);
