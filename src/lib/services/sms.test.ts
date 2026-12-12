import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { phoneFormatMessage, phoneSchema } from "../schemas/signer.ts";
import { buildSigningText, maskPhone } from "../signing-texts.ts";
import { canSendText, createSmsService, SmsSendError } from "./sms.ts";

const TWILIO = {
  SMS_DRIVER: "twilio",
  TWILIO_ACCOUNT_SID: "AC123",
  TWILIO_AUTH_TOKEN: "secret",
  TWILIO_FROM: "+15550001111",
};

function fakeFetch(status: number, payload: unknown) {
  const calls: { init: RequestInit; url: string }[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push({ init, url });
    return new Response(JSON.stringify(payload), { status });
  }) as unknown as typeof fetch;

  return { calls, fetchImpl };
}

test("no SMS_DRIVER means no texts", () => {
  assert.equal(createSmsService({}), null);
  assert.equal(canSendText({}), false);
});

test("an unknown driver or a Twilio setup missing a key is refused", () => {
  assert.throws(
    () => createSmsService({ SMS_DRIVER: "pigeon" }),
    /Unknown SMS_DRIVER/,
  );
  assert.throws(
    () => createSmsService({ ...TWILIO, TWILIO_AUTH_TOKEN: "" }),
    /needs TWILIO_AUTH_TOKEN/,
  );
  assert.equal(canSendText({ ...TWILIO, TWILIO_FROM: "" }), false);
  assert.equal(canSendText(TWILIO), true);
});

test("Twilio is sent the number, the text and the sender", async () => {
  const { calls, fetchImpl } = fakeFetch(201, { sid: "SM1" });
  const sms = createSmsService(TWILIO, fetchImpl)!;

  assert.deepEqual(await sms.send("+15551234567", "Hello"), {
    messageId: "SM1",
  });
  assert.equal(
    calls[0]!.url,
    "https://api.twilio.com/2010-04-01/Accounts/AC123/Messages.json",
  );
  assert.equal(
    (calls[0]!.init.headers as Record<string, string>).Authorization,
    `Basic ${Buffer.from("AC123:secret").toString("base64")}`,
  );
  const form = calls[0]!.init.body as URLSearchParams;
  assert.equal(form.get("To"), "+15551234567");
  assert.equal(form.get("Body"), "Hello");
  assert.equal(form.get("From"), "+15550001111");
});

test("a Messaging Service SID is sent as one", async () => {
  const { calls, fetchImpl } = fakeFetch(201, { sid: "SM2" });

  await createSmsService({ ...TWILIO, TWILIO_FROM: "MG999" }, fetchImpl)!.send(
    "+15551234567",
    "Hi",
  );

  const form = calls[0]!.init.body as URLSearchParams;
  assert.equal(form.get("MessagingServiceSid"), "MG999");
  assert.equal(form.get("From"), null);
});

test("a text Twilio refuses fails with its reason", async () => {
  const { fetchImpl } = fakeFetch(400, {
    code: 21610,
    message: "Attempt to send to unsubscribed recipient",
  });

  await assert.rejects(
    createSmsService(TWILIO, fetchImpl)!.send("+15551234567", "Hi"),
    (error: unknown) =>
      error instanceof SmsSendError &&
      error.code === "21610" &&
      /unsubscribed/.test(error.message),
  );
});

test("the capture driver writes each text to the outbox", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "sms-outbox-"));

  try {
    const sms = createSmsService({
      NODE_ENV: "test",
      SMS_CAPTURE_DIR: dir,
      SMS_DRIVER: "capture",
    })!;
    const { messageId } = await sms.send("+15551234567", "Sign here");
    const [file] = await readdir(dir);
    const saved = JSON.parse(await readFile(path.join(dir, file!), "utf8"));

    assert.equal(saved.to, "+15551234567");
    assert.equal(saved.body, "Sign here");
    assert.equal(saved.messageId, messageId);
  } finally {
    await rm(dir, { force: true, recursive: true });
  }
});

test("phone numbers are saved in international form", () => {
  assert.equal(phoneSchema.parse(" +1 (555) 123-4567 "), "+15551234567");
  assert.equal(phoneSchema.parse("+44 20 7946 0958"), "+442079460958");

  for (const bad of ["5551234567", "+0123456789", "+1 555", "+1555abc4567"]) {
    const result = phoneSchema.safeParse(bad);

    assert.equal(result.success, false, bad);
    assert.equal(result.error?.issues[0]?.message, phoneFormatMessage);
  }
});

test("the text carries the link, and only the last digits are logged", () => {
  const input = {
    envelopeId: "e",
    envelopeTitle: "Lease",
    kind: "invitation" as const,
    senderName: "Acme",
    signerId: "s",
    signingUrl: "https://sign.example.com/sign/abc",
  };

  assert.equal(
    buildSigningText(input),
    'Acme sent you "Lease" to sign: https://sign.example.com/sign/abc Reply STOP to opt out.',
  );
  assert.equal(
    buildSigningText({ ...input, kind: "reminder", role: "approver" }),
    'Reminder: "Lease" from Acme is waiting for you to approve: https://sign.example.com/sign/abc',
  );
  assert.match(
    buildSigningText({ ...input, envelopeTitle: "x".repeat(200) }),
    /"x{59}…"/,
  );
  assert.equal(maskPhone("+15551234567"), "•••4567");
});
