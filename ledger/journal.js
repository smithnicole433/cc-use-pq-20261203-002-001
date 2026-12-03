import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { applyBatch, newProjection } from './projection.js';

const ROOT_HASH = '0'.repeat(64);
const SCHEMA_VERSION = 1;
const BATCH_SIZE = 128;

export class StaleJournal extends Error {}

function digest(revision, previous, payload) {
  return createHash('sha256').update(JSON.stringify([revision, previous, payload])).digest('hex');
}

function configure(db) {
  db.exec('PRAGMA busy_timeout=3000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL');
  db.exec('BEGIN IMMEDIATE');
  try {
    const { user_version: version } = db.prepare('PRAGMA user_version').get();
    if (version === 0) {
      db.exec(`
        CREATE TABLE batches (
          revision INTEGER PRIMARY KEY CHECK (revision > 0),
          previous TEXT NOT NULL CHECK (length(previous) = 64),
          hash TEXT NOT NULL CHECK (length(hash) = 64),
          payload TEXT NOT NULL
        ) STRICT;
        PRAGMA user_version=1;
      `);
    } else if (version !== SCHEMA_VERSION) {
      throw new Error('当前版本无法读取此账本格式');
    }
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function decodeBatch(row, state, previous) {
  if (row.revision !== state.revision + 1 || row.previous !== previous ||
      digest(row.revision, previous, row.payload) !== row.hash) {
    throw new Error('账本批次校验失败，位置 ' + row.revision);
  }
  const batch = JSON.parse(row.payload);
  if (batch.revision !== row.revision || !Number.isSafeInteger(batch.time) || batch.time <= state.time ||
      typeof batch.siteId !== 'string' || typeof batch.actor !== 'string' ||
      !Array.isArray(batch.events) || batch.events.length === 0) {
    throw new Error('账本批次格式无效，位置 ' + row.revision);
  }
  return batch;
}

export class Journal {
  #db;
  #state = newProjection();
  #hash = ROOT_HASH;
  #tail;
  #read;
  #insert;
  #failed = false;

  constructor(path) {
    this.#db = new DatabaseSync(path);
    try {
      configure(this.#db);
      this.#tail = this.#db.prepare('SELECT revision, hash FROM batches ORDER BY revision DESC LIMIT 1');
      this.#read = this.#db.prepare(
        'SELECT revision, previous, hash, payload FROM batches WHERE revision > ? AND revision <= ? ORDER BY revision LIMIT ?'
      );
      this.#insert = this.#db.prepare('INSERT INTO batches(revision, previous, hash, payload) VALUES (?, ?, ?, ?)');
      this.view();
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  #sameTail(tail) {
    return (tail?.revision ?? 0) === this.#state.revision && (tail?.hash ?? ROOT_HASH) === this.#hash;
  }

  view() {
    if (this.#failed) throw new Error('账本校验失败，服务已停止使用此账本');
    try {
      const tail = this.#tail.get();
      if (this.#sameTail(tail)) return this.#state;
      const limit = tail?.revision ?? 0;
      while (this.#state.revision < limit) {
        const rows = this.#read.all(this.#state.revision, limit, BATCH_SIZE);
        if (rows.length === 0) throw new Error('账本批次不完整');
        for (const row of rows) {
          const batch = decodeBatch(row, this.#state, this.#hash);
          applyBatch(this.#state, batch);
          this.#hash = row.hash;
        }
      }
      if (!this.#sameTail(tail)) throw new Error('账本末端与当前状态不一致');
      return this.#state;
    } catch (error) {
      this.#failed = true;
      throw error;
    }
  }

  append({ siteId, actor, time, revision, events }) {
    if (this.#failed) throw new Error('账本校验失败，无法追加');
    if (revision !== this.#state.revision || time <= this.#state.time) throw new StaleJournal();
    if (events.length === 0) return;
    const batch = { revision: revision + 1, siteId, actor, time, events };
    const payload = JSON.stringify(batch);
    const hash = digest(batch.revision, this.#hash, payload);
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      if (!this.#sameTail(this.#tail.get())) throw new StaleJournal();
      this.#insert.run(batch.revision, this.#hash, hash, payload);
      this.#db.exec('COMMIT');
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
    this.view();
  }

  close() {
    this.#db.close();
  }
}

export function isJournalBusy(error) {
  return error?.code === 'ERR_SQLITE_ERROR' && (error.errcode & 0xff) === 5;
}
