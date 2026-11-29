-- What a number is: a collector reports metrics, and each metric on each host, for
-- each thing it describes, is a series. A new collector only ever adds rows here.
--
-- What the writer numbers is numbered once, which the database makes sure of rather
-- than the writer alone. Only these small tables have keys: they gain rows only for
-- something new, and DuckDB leaves each key's index on disk until a lookup needs it.
-- The tables of numbers have none, as sorting them is what makes reading them quick.
-- A unique index of a name would stop the table being altered until it was dropped,
-- as DuckDB won't change a table an index depends on, which a key doesn't.
CREATE TABLE collectors (
    id   INTEGER NOT NULL PRIMARY KEY,
    name VARCHAR NOT NULL
);

CREATE TABLE metrics (
    id           INTEGER NOT NULL PRIMARY KEY,
    collector_id INTEGER NOT NULL,
    name         VARCHAR NOT NULL,
    data_type    VARCHAR NOT NULL
);

-- A host is known here by a number, to keep series small, and by the main
-- database's ID, as everywhere else.
CREATE TABLE hosts (
    number  INTEGER NOT NULL PRIMARY KEY,
    host_id VARCHAR NOT NULL
);

CREATE TABLE series (
    id          BIGINT  NOT NULL PRIMARY KEY,
    metric_id   INTEGER NOT NULL,
    host_number INTEGER NOT NULL
);

-- What a series describes, like a disk's mount point. Most have one or none.
CREATE TABLE series_labels (
    series_id BIGINT  NOT NULL,
    name      VARCHAR NOT NULL,
    value     VARCHAR NOT NULL
);

-- New numbers land here in the order they arrive.
CREATE TABLE samples_recent (
    time      TIMESTAMP NOT NULL,
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    value     DOUBLE    NOT NULL
);

-- Finished hours, sorted so that a query only reads the blocks it needs. Bools are
-- stored as 0 or 1, and a metric's `data_type` says what a number really is.
CREATE TABLE samples (
    time      TIMESTAMP NOT NULL,
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    value     DOUBLE    NOT NULL
);

CREATE VIEW all_samples AS
    SELECT * FROM samples UNION ALL SELECT * FROM samples_recent;

-- Text, only when it changes. No value, NULL, means it stopped being reported.
CREATE TABLE texts (
    time      TIMESTAMP NOT NULL,
    series_id BIGINT    NOT NULL,
    value     VARCHAR
);

-- What each chart in the catalog showed, 5 minutes and an hour at a time, so long
-- ranges are quick and outlast the samples. Each keeps the lowest and highest value,
-- so spikes survive, and the total and how many there were, so averages stay exact
-- however many are combined. `metric` is the catalog's name, like cpu.usage, and
-- `series` is the name of the line, like a disk's mount point.
CREATE TABLE rollups_five_minute (
    metric      VARCHAR   NOT NULL,
    host_number INTEGER   NOT NULL,
    series      VARCHAR   NOT NULL,
    time        TIMESTAMP NOT NULL,
    low         DOUBLE    NOT NULL,
    high        DOUBLE    NOT NULL,
    summed      DOUBLE    NOT NULL,
    samples     BIGINT    NOT NULL
);

CREATE TABLE rollups_hour (
    metric      VARCHAR   NOT NULL,
    host_number INTEGER   NOT NULL,
    series      VARCHAR   NOT NULL,
    time        TIMESTAMP NOT NULL,
    low         DOUBLE    NOT NULL,
    high        DOUBLE    NOT NULL,
    summed      DOUBLE    NOT NULL,
    samples     BIGINT    NOT NULL
);

-- How far each metric is rolled up: every hour before this.
CREATE TABLE rollup_progress (
    metric     VARCHAR   NOT NULL,
    done_until TIMESTAMP NOT NULL
);

-- Hours that got samples after they were rolled up, to be rolled up again, by when
-- each starts.
CREATE TABLE rollup_redo (
    hour TIMESTAMP NOT NULL
);

-- What's said as entries, one reading of one metric for one series at a time, in
-- tables of its own until the ones above for collectors' output are gone, when
-- these take their names.
--
-- A metric by its whole name, like cpu.usage. Its kind is whatever its first value
-- was, int, float, flag or text, and a number that's ever had a fraction is a float
-- from then on. There's none until it has a value, as a run with nothing to say for
-- a metric doesn't say what it is.
CREATE TABLE entry_metrics (
    id   INTEGER NOT NULL PRIMARY KEY,
    name VARCHAR NOT NULL,
    kind VARCHAR
);

CREATE TABLE entry_series (
    id          BIGINT  NOT NULL PRIMARY KEY,
    metric_id   INTEGER NOT NULL,
    host_number INTEGER NOT NULL
);

-- What tells a series from its metric's others, like a disk's mount point: a list
-- of values, in the order the metric's description names them, which is all there
-- is to tell them by. Most have one or none.
CREATE TABLE entry_series_values (
    series_id BIGINT  NOT NULL,
    position  INTEGER NOT NULL,
    value     VARCHAR NOT NULL
);

-- Numbers as they were sent, at the time each was read. A running total is kept as
-- the total, and its rate is worked out when it's read. New ones land here in the
-- order they arrive.
CREATE TABLE entry_numbers_recent (
    time      TIMESTAMP NOT NULL,
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    value     DOUBLE    NOT NULL
);

-- Finished hours, sorted so that a query only reads the blocks it needs, with a
-- reading that was sent twice kept once.
CREATE TABLE entry_numbers (
    time      TIMESTAMP NOT NULL,
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    value     DOUBLE    NOT NULL
);

CREATE VIEW entry_all_numbers AS
    SELECT * FROM entry_numbers UNION ALL SELECT * FROM entry_numbers_recent;

-- Yes or no, kept the same way: as it arrives, and then sorted.
CREATE TABLE entry_flags_recent (
    time      TIMESTAMP NOT NULL,
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    value     BOOLEAN   NOT NULL
);

CREATE TABLE entry_flags (
    time      TIMESTAMP NOT NULL,
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    value     BOOLEAN   NOT NULL
);

CREATE VIEW entry_all_flags AS
    SELECT * FROM entry_flags UNION ALL SELECT * FROM entry_flags_recent;

-- Text, only when it changes. No value, NULL, means it stopped.
CREATE TABLE entry_texts (
    time      TIMESTAMP NOT NULL,
    series_id BIGINT    NOT NULL,
    value     VARCHAR
);

-- The latest reading of each series: when it was read, and its value in the column
-- for its kind. All three are NULL when its run had nothing to say, which is still
-- worth a row, as it says the run happened. A number has the one read before it
-- too, so the latest rate of a running total takes one row to work out. A reading
-- that arrives late never replaces a newer one here.
CREATE TABLE entry_latest (
    series_id       BIGINT    NOT NULL PRIMARY KEY,
    time            TIMESTAMP NOT NULL,
    number          DOUBLE,
    flag            BOOLEAN,
    text            VARCHAR,
    previous_time   TIMESTAMP,
    previous_number DOUBLE
);

-- What each series of numbers came to, 5 minutes and an hour at a time, so long
-- ranges are quick and outlast the readings. Each keeps the lowest and highest
-- value, so spikes survive, and the total and how many there were, so averages stay
-- exact however many are combined. A running total is rolled up as its rate, a
-- second, which is what a chart of it shows.
CREATE TABLE entry_rollups_five_minute (
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    time      TIMESTAMP NOT NULL,
    low       DOUBLE    NOT NULL,
    high      DOUBLE    NOT NULL,
    summed    DOUBLE    NOT NULL,
    samples   BIGINT    NOT NULL
);

CREATE TABLE entry_rollups_hour (
    metric_id INTEGER   NOT NULL,
    series_id BIGINT    NOT NULL,
    time      TIMESTAMP NOT NULL,
    low       DOUBLE    NOT NULL,
    high      DOUBLE    NOT NULL,
    summed    DOUBLE    NOT NULL,
    samples   BIGINT    NOT NULL
);

-- A yes or no is never averaged: what's kept of each 5 minutes and hour is whether
-- it was ever yes and whether it was ever no, so a span was always one, always the
-- other, or both.
CREATE TABLE entry_flag_rollups_five_minute (
    metric_id  INTEGER   NOT NULL,
    series_id  BIGINT    NOT NULL,
    time       TIMESTAMP NOT NULL,
    ever_true  BOOLEAN   NOT NULL,
    ever_false BOOLEAN   NOT NULL
);

CREATE TABLE entry_flag_rollups_hour (
    metric_id  INTEGER   NOT NULL,
    series_id  BIGINT    NOT NULL,
    time       TIMESTAMP NOT NULL,
    ever_true  BOOLEAN   NOT NULL,
    ever_false BOOLEAN   NOT NULL
);

-- How far entries are rolled up: every hour before this, in the one row there is
-- once any hour has been. Every metric is rolled up, so they all get as far.
CREATE TABLE entry_rollup_progress (
    done_until TIMESTAMP NOT NULL
);

-- Hours that got entries after they were rolled up, to be rolled up again, by when
-- each starts.
CREATE TABLE entry_rollup_redo (
    hour TIMESTAMP NOT NULL
);
