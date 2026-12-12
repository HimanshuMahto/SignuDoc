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
  correctSentEnvelopeSigner,
  getDraftSignerStepDataForUser,
  getEnvelopeDetailDataForUser,
  replaceDraftEnvelopeFields,
  replaceDraftEnvelopeSigners,
  sendDraftEnvelope,
} from "./envelopes.ts";
import { sendManualEnvelopeNudge } from "./reminders.ts";
import type { EnvelopeRecord } from "./schemas/envelope.ts";
import {
  listAuditEventsForEnvelope,
  verifyAuditChain,
} from "./services/audit.ts";
import { renderEnvelopeCertificatePdf } from "./services/pdf-finalize.ts";
import { SmsSendError, type SmsService } from "./services/sms.ts";
import { createStorageService } from "./services/storage.ts";
import { textSigningLink, textSigningLinks } from "./signing-texts.ts";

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

async function certificateText(envelopeId: string, userId: string) {
  const row = (
    await database.query<{
      created_at: number;
      source_pdf_filename: string;
      source_pdf_hash: string;
      source_pdf_key: string;
      source_pdf_size_bytes: number;
      title: string;
      updated_at: number;
    }>(`select * from envelopes where id = $1`, [envelopeId])
  ).rows[0]!;
  const now = Math.floor(Date.now() / 1000);
  const envelope: EnvelopeRecord = {
    completedAt: now,
    createdAt: row.created_at,
    declinedAt: null,
    evidenceKey: null,
    id: envelopeId,
    pageCount: 1,
    sentAt: now - 60,
    signedPdfKey: null,
    sourcePdfFilename: row.source_pdf_filename,
    sourcePdfHash: row.source_pdf_hash,
    sourcePdfKey: row.source_pdf_key,
    sourcePdfSizeBytes: row.source_pdf_size_bytes,
    status: "completed",
    title: row.title,
    updatedAt: row.updated_at,
    userId,
    voidedAt: null,
  };
  const pdf = await renderEnvelopeCertificatePdf(
    {
      auditEvents: await listAuditEventsForEnvelope(envelopeId, database),
      envelope,
      signers: [],
    },
    { seal: (document) => document.save() },
  );
  const pdfjs = await import("pdfjs-dist/legacy/build/pdf.mjs");
  const document = await pdfjs.getDocument({
    data: new Uint8Array(pdf),
    useSystemFonts: false,
    verbosity: 0,
  }).promise;
  const parts: string[] = [];

  for (let page = 1; page <= document.numPages; page += 1) {
    const content = await (await document.getPage(page)).getTextContent();

    parts.push(
      content.items.map((item: { str?: string }) => item.str ?? "").join(" "),
    );
  }

  await document.destroy();

  return parts.join(" ").replace(/\s+/g, " ");
}

test("a text the provider refuses is noted as not delivered, with its error code", async () => {
  const { envelopeId, userId } = await createDraft();
  const saved = await replaceDraftEnvelopeSigners(
    userId,
    envelopeId,
    {
      signers: [
        {
          email: `fay-${randomUUID()}@example.test`,
          name: "Fay Failed",
          phone: "+15550105310",
        },
      ],
    },
    database,
  );
  const signerId = saved.signers[0]!.id;
  const input = {
    envelopeId,
    envelopeTitle: "Lease",
    kind: "invitation" as const,
    senderName: "Sam Sender",
    signerId,
    signingUrl: "https://sign.example.test/sign/abc",
  };
  const refusing: SmsService = {
    send: () =>
      Promise.reject(
        new SmsSendError(
          "Twilio refused the text (572002): No Twilio trial phone number is assigned for account AC0123",
          "572002",
        ),
      ),
  };
  const unreachable: SmsService = {
    send: () => Promise.reject(new Error("fetch failed")),
  };

  // Neither throws: the send or reminder it belongs to goes on.
  await textSigningLink(input, { database, smsService: refusing });
  await textSigningLink(
    { ...input, kind: "reminder" },
    { database, smsService: unreachable },
  );

  const events = await database.query<{
    event: string;
    metadata: Record<string, unknown>;
  }>(
    `select event, metadata from audit_events where envelope_id = $1 order by sequence`,
    [envelopeId],
  );

  assert.deepEqual(
    events.rows.map((row) => [row.event, row.metadata]),
    [
      [
        "text_failed",
        {
          errorCode: "572002",
          recipient: "•••5310",
          signerId,
          template: "signing_invitation",
        },
      ],
      [
        "text_failed",
        {
          errorCode: null,
          recipient: "•••5310",
          signerId,
          template: "reminder",
        },
      ],
    ],
  );
  assert.doesNotMatch(
    JSON.stringify(events.rows),
    /AC0123|\+15550105310/,
    "neither the provider's message nor the full number is kept",
  );
  assert.equal((await verifyAuditChain(envelopeId, database)).ok, true);

  const detail = await getEnvelopeDetailDataForUser(
    userId,
    envelopeId,
    database,
  );
  const failed = detail!.timeline.filter((item) =>
    item.description.startsWith("Text message could not be delivered"),
  );

  assert.deepEqual(
    failed
      .map((item) => [item.description, item.tone])
      .sort(([left], [right]) => left!.localeCompare(right!)),
    [
      ["Text message could not be delivered to •••5310", "danger"],
      [
        "Text message could not be delivered to •••5310 (error 572002)",
        "danger",
      ],
    ],
  );

  const certificate = await certificateText(envelopeId, userId);

  assert.match(
    certificate,
    /text signing invitation to •••5310 refused by the SMS provider \(error 572002\)/,
  );
  assert.match(
    certificate,
    /text reminder to •••5310 refused by the SMS provider/,
  );
});

test("correcting a signer to a new email drops their number, so the person replaced is not texted", async () => {
  const { envelopeId, userId } = await createDraft();
  const phone = `+1555${String(Math.floor(Math.random() * 1e7)).padStart(7, "0")}`;
  const saved = await replaceDraftEnvelopeSigners(
    userId,
    envelopeId,
    {
      signers: [
        {
          email: `cora-${randomUUID()}@example.test`,
          name: "Cora Corrected",
          phone,
        },
      ],
    },
    database,
  );
  const signerId = saved.signers[0]!.id;

  await replaceDraftEnvelopeFields(
    userId,
    envelopeId,
    {
      fields: [
        {
          height: 0.05,
          page: 1,
          required: true,
          signerId,
          type: "signature" as const,
          width: 0.2,
          x: 0.1,
          y: 0.1,
        },
      ],
    },
    database,
  );
  await sendDraftEnvelope(
    userId,
    envelopeId,
    { senderEmail: "sam@example.test", senderName: "Sam Sender" },
    { database },
  );
  assert.equal((await textsTo(phone)).length, 1);

  const correct = (body: Record<string, string>) =>
    correctSentEnvelopeSigner(
      userId,
      envelopeId,
      signerId,
      body,
      {
        ipAddress: "203.0.113.8",
        senderEmail: "sam@example.test",
        senderName: "Sam Sender",
        userAgent: "test",
      },
      { database },
    );
  const savedPhone = async () =>
    (
      await database.query<{ phone: string | null }>(
        `select phone from signers where id = $1`,
        [signerId],
      )
    ).rows[0]!.phone;

  // Fixing the name is the same person: the number stays and gets the new link.
  await correct({ name: "Cora Fixed" });
  assert.equal(await savedPhone(), phone);
  assert.equal((await textsTo(phone)).length, 2);

  // A new address can be someone else: the old number is dropped, not texted.
  await correct({ email: `someone-else-${randomUUID()}@example.test` });
  assert.equal(await savedPhone(), null);
  assert.equal((await textsTo(phone)).length, 2);
});

test("texts to several signers go out together, and their audit notes still chain", async () => {
  const { envelopeId, userId } = await createDraft();
  const saved = await replaceDraftEnvelopeSigners(
    userId,
    envelopeId,
    {
      signers: ["+15550100001", "+15550100002", "+15550100003"].map(
        (phone, index) => ({
          email: `para-${index}-${randomUUID()}@example.test`,
          name: `Para ${index}`,
          phone,
        }),
      ),
    },
    database,
  );
  let started = 0;
  let releaseAll!: () => void;
  const allStarted = new Promise<void>((resolve) => {
    releaseAll = resolve;
  });
  // Each send waits until every send has started: one at a time would hang.
  const together: SmsService = {
    async send() {
      started += 1;
      if (started === saved.signers.length) releaseAll();
      await Promise.race([
        allStarted,
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error("texts were sent one by one")),
            2000,
          ),
        ),
      ]);
      return { messageId: `SM${randomUUID().replaceAll("-", "")}` };
    },
  };

  await textSigningLinks(
    saved.signers.map((signer) => ({
      envelopeId,
      envelopeTitle: "Lease",
      kind: "invitation" as const,
      senderName: "Sam Sender",
      signerId: signer.id,
      signingUrl: `https://sign.example.test/sign/${signer.id}`,
    })),
    { database, smsService: together },
  );

  assert.deepEqual(
    (await textEvents(envelopeId)).map((metadata) => metadata.recipient),
    ["•••0001", "•••0002", "•••0003"],
  );
  assert.equal((await verifyAuditChain(envelopeId, database)).ok, true);
});
