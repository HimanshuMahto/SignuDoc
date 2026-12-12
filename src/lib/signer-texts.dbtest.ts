import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";

import { PDFDocument } from "pdf-lib";
import type pg from "pg";

import { openTestDatabase } from "./db/test-database.ts";
import {
  getDraftSignerStepDataForUser,
  replaceDraftEnvelopeFields,
  replaceDraftEnvelopeSigners,
  sendDraftEnvelope,
} from "./envelopes.ts";
import { sendManualEnvelopeNudge } from "./reminders.ts";
import { verifyAuditChain } from "./services/audit.ts";
import { createStorageService } from "./services/storage.ts";

// Texting signers their link, against a real Postgres: a signer with a
// mobile number is texted the same link as their email, on sending and on
// each reminder, and each text is in the audit trail with the last four
// digits only. Run with `npm run test:db`.

process.env.APP_URL ??= "https://sign.example.test";

let database: pg.Pool;
let workDir: string;
const createdUsers: string[] = [];

before(async () => {
  database = await openTestDatabase();
  globalThis.__signudocPgPool = database;
  workDir = await mkdtemp(path.join(tmpdir(), "signudoc-texts-"));
  Object.assign(process.env, {
    EMAIL_CAPTURE_DIR: path.join(workDir, "outbox"),
    EMAIL_DRIVER: "capture",
    SMS_CAPTURE_DIR: path.join(workDir, "sms"),
    SMS_DRIVER: "capture",
    STORAGE_DRIVER: "local",
    STORAGE_LOCAL_DIR: workDir,
  });
});

after(async () => {
  delete process.env.SMS_DRIVER;
  await database.query(`delete from public."user" where id = any($1)`, [
    createdUsers,
  ]);
  await database.end();
  await rm(workDir, { force: true, recursive: true });
});

async function createDraft() {
  const userId = randomUUID();
  const envelopeId = randomUUID();
  const pdf = await PDFDocument.create();

  pdf.addPage([612, 792]);

  const bytes = await pdf.save();
  const key = `test/${envelopeId}.pdf`;

  createdUsers.push(userId);
  await database.query(
    `insert into public."user" (id, name, email, role) values ($1, 'Sam Sender', $2, 'user')`,
    [userId, `${userId}@example.test`],
  );
  await createStorageService().putObject({
    body: bytes,
    contentType: "application/pdf",
    key,
  });
  await database.query(
    `
      insert into envelopes (
        id, user_id, title, status, source_pdf_key, source_pdf_filename,
        source_pdf_size_bytes, page_count, source_pdf_hash
      ) values ($1, $2, 'Lease', 'draft', $3, 'lease.pdf', $4, 1, $5)
    `,
    [
      envelopeId,
      userId,
      key,
      bytes.length,
      createHash("sha256").update(bytes).digest("hex"),
    ],
  );
  await database.query(
    `
      insert into envelope_pages (id, envelope_id, page_number, width_pt, height_pt)
      values ($1, $2, 1, 612, 792)
    `,
    [randomUUID(), envelopeId],
  );

  return { envelopeId, userId };
}

async function textsTo(phone: string) {
  const dir = process.env.SMS_CAPTURE_DIR!;
  const files = await readdir(dir).catch(() => [] as string[]);
  const texts = await Promise.all(
    files
      .filter((file) => file.endsWith(".json"))
      .map(
        async (file) =>
          JSON.parse(await readFile(path.join(dir, file), "utf8")) as {
            body: string;
            to: string;
          },
      ),
  );

  return texts.filter((text) => text.to === phone).map((text) => text.body);
}

async function textEvents(envelopeId: string) {
  const result = await database.query<{ metadata: Record<string, unknown> }>(
    `select metadata from audit_events where envelope_id = $1 and event = 'text_sent' order by sequence`,
    [envelopeId],
  );

  return result.rows.map((row) => row.metadata);
}

test("a signer with a mobile number is texted their link on send and on reminders", async () => {
  const { envelopeId, userId } = await createDraft();
  const phone = `+1555${String(Math.floor(Math.random() * 1e7)).padStart(7, "0")}`;
  const saved = await replaceDraftEnvelopeSigners(
    userId,
    envelopeId,
    {
      signers: [
        {
          email: `tex-${randomUUID()}@example.test`,
          name: "Tex Texted",
          phone: `${phone.slice(0, 2)} (${phone.slice(2, 5)}) ${phone.slice(5)}`,
        },
        { email: `em-${randomUUID()}@example.test`, name: "Em Emailed" },
      ],
    },
    database,
  );
  const [texted, emailed] = saved.signers;

  assert.equal(texted!.phone, phone, "saved in international form");
  assert.equal(emailed!.phone, null);

  // Saving again without the number keeps it; the signers page sees it.
  await replaceDraftEnvelopeSigners(
    userId,
    envelopeId,
    {
      signers: saved.signers.map(({ email, id, name }) => ({
        email,
        id,
        name,
      })),
    },
    database,
  );
  const step = await getDraftSignerStepDataForUser(
    userId,
    envelopeId,
    database,
  );

  assert.equal(step?.textEnabled, true);
  assert.equal(step?.signers[0]?.phone, phone);

  await replaceDraftEnvelopeFields(
    userId,
    envelopeId,
    {
      fields: saved.signers.map((signer, index) => ({
        height: 0.05,
        page: 1,
        required: true,
        signerId: signer.id,
        type: "signature" as const,
        width: 0.2,
        x: 0.1,
        y: 0.1 + index * 0.1,
      })),
    },
    database,
  );
  await sendDraftEnvelope(
    userId,
    envelopeId,
    { senderEmail: "sam@example.test", senderName: "Sam Sender" },
    { database },
  );

  const [invitation] = await textsTo(phone);
  assert.match(
    invitation!,
    /^Sam Sender sent you "Lease" to sign: https:\/\/sign\.example\.test\/sign\/\S+ Reply STOP to opt out\.$/,
  );

  await sendManualEnvelopeNudge(
    userId,
    envelopeId,
    { senderEmail: "sam@example.test", senderName: "Sam Sender" },
    { database, nowUnixTimestamp: Math.floor(Date.now() / 1000) + 3 * 86400 },
  );

  const texts = await textsTo(phone);
  assert.equal(texts.length, 2);
  assert.match(texts[1]!, /^Reminder: "Lease" from Sam Sender/);
  assert.notEqual(
    texts[0]!.match(/\/sign\/(\S+)/)![1],
    texts[1]!.match(/\/sign\/(\S+)/)![1],
    "the reminder carries the new link",
  );

  assert.deepEqual(
    (await textEvents(envelopeId)).map((metadata) => [
      metadata.recipient,
      metadata.signerId,
      metadata.template,
    ]),
    [
      [`•••${phone.slice(-4)}`, texted!.id, "signing_invitation"],
      [`•••${phone.slice(-4)}`, texted!.id, "reminder"],
    ],
  );
  assert.equal((await verifyAuditChain(envelopeId, database)).ok, true);

  // A number that is not international is refused by the database too.
  await assert.rejects(
    database.query(`update signers set phone = '5551234567' where id = $1`, [
      emailed!.id,
    ]),
  );
});
