import { type DbExecutor, getDb, queryOne } from "./db/connection.ts";
import { recordAuditEvent } from "./services/audit.ts";
import {
  createSmsService,
  SmsSendError,
  type SmsService,
} from "./services/sms.ts";

export type SigningTextInput = {
  envelopeId: string;
  envelopeTitle: string;
  kind: "invitation" | "reminder";
  role?: "approver" | "signer";
  senderName: string;
  signerId: string;
  signingUrl: string;
};

const MAX_TITLE_LENGTH = 60;

export function buildSigningText(input: SigningTextInput): string {
  const title =
    input.envelopeTitle.length > MAX_TITLE_LENGTH
      ? `${input.envelopeTitle.slice(0, MAX_TITLE_LENGTH - 1)}…`
      : input.envelopeTitle;
  const action = input.role === "approver" ? "approve" : "sign";

  return input.kind === "reminder"
    ? `Reminder: "${title}" from ${input.senderName} is waiting for you to ${action}: ${input.signingUrl}`
    : `${input.senderName} sent you "${title}" to ${action}: ${input.signingUrl} Reply STOP to opt out.`;
}

/** The last four digits only, for the audit trail and the certificate. */
export function maskPhone(phone: string): string {
  return `•••${phone.slice(-4)}`;
}

/**
 * Texts the signer the same link their email carries, when they have a
 * mobile number and the install can send texts. The email stays the
 * invitation of record, so a text that fails never undoes it: it is logged,
 * and noted in the audit trail as text_failed so the sender sees it.
 */
export async function textSigningLink(
  input: SigningTextInput,
  options: TextSigningLinkOptions = {},
): Promise<void> {
  await textSigningLinks([input], options);
}

type TextSigningLinkOptions = {
  database?: DbExecutor;
  smsService?: SmsService | null;
};

/**
 * textSigningLink for several signers. The texts go out together, so one slow
 * provider call does not hold up the rest; their audit notes are written one
 * after another, as the envelope's audit chain needs.
 */
export async function textSigningLinks(
  inputs: readonly SigningTextInput[],
  { database = getDb(), smsService }: TextSigningLinkOptions = {},
): Promise<void> {
  if (inputs.length === 0) {
    return;
  }

  let sms: SmsService | null;

  try {
    sms = smsService === undefined ? createSmsService() : smsService;
  } catch (error) {
    console.error("Texting signing links failed:", error);
    return;
  }

  if (!sms) {
    return;
  }

  const outcomes = await Promise.all(
    inputs.map((input) => sendSigningText(input, sms, database)),
  );

  for (const outcome of outcomes) {
    if (outcome) {
      await recordTextEvent(
        outcome.event,
        outcome.metadata,
        outcome.envelopeId,
        database,
      );
    }
  }
}

async function sendSigningText(
  input: SigningTextInput,
  sms: SmsService,
  database: DbExecutor,
): Promise<{
  envelopeId: string;
  event: "text_failed" | "text_sent";
  metadata: Record<string, string | null>;
} | null> {
  let phone: string | null | undefined;

  try {
    phone = (
      await queryOne<{ phone: string | null }>(
        database,
        `SELECT phone FROM signers WHERE id = $1`,
        [input.signerId],
      )
    )?.phone;
  } catch (error) {
    console.error(
      `Texting the signing link for envelope ${input.envelopeId} failed:`,
      error,
    );
    return null;
  }

  if (!phone) {
    return null;
  }

  const metadata = {
    recipient: maskPhone(phone),
    signerId: input.signerId,
    template: input.kind === "reminder" ? "reminder" : "signing_invitation",
  };

  try {
    const { messageId } = await sms.send(phone, buildSigningText(input));

    return {
      envelopeId: input.envelopeId,
      event: "text_sent",
      metadata: { ...metadata, messageId },
    };
  } catch (error) {
    console.error(
      `Texting the signing link for envelope ${input.envelopeId} failed:`,
      error,
    );

    // Only the provider's code: its message can name the account.
    return {
      envelopeId: input.envelopeId,
      event: "text_failed",
      metadata: {
        ...metadata,
        errorCode: error instanceof SmsSendError ? error.code : null,
      },
    };
  }
}

async function recordTextEvent(
  event: "text_failed" | "text_sent",
  metadata: Record<string, string | null>,
  envelopeId: string,
  database: DbExecutor,
): Promise<void> {
  try {
    await recordAuditEvent(
      { actorType: "system", envelopeId, event, metadata },
      database,
    );
  } catch (error) {
    // The text went out (or did not) either way; a missing note must not
    // undo the send or the reminder it belongs to.
    console.error(
      `Recording ${event} for envelope ${envelopeId} failed:`,
      error,
    );
  }
}
