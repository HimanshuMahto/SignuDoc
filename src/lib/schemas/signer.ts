import { z } from "zod";

import {
  MAX_COPY_RECIPIENTS_PER_ENVELOPE,
  MAX_SIGNERS_CEILING,
  recipientRoles,
  signatureMeanings,
  signerStatuses,
} from "../types/domain.ts";
import {
  emailSchema,
  idSchema,
  nameSchema,
  optionalTrimmedString,
  unixTimestampSchema,
} from "./common.ts";

export const signerStatusSchema = z.enum(signerStatuses);
export const recipientRoleSchema = z.enum(recipientRoles);
export const duplicateSignerEmailMessage =
  "Two signers can share an email address only if their names are different.";
export const duplicateCopyRecipientEmailMessage =
  "This address is already a signer or a copy recipient.";

/**
 * Who a signer is, for telling the signers of one envelope apart. Two
 * signers may share an email address, as a couple with one inbox does, when
 * their names differ: each still has their own signing link, emailed code
 * and fields, and the certificate names each of them. The same name at the
 * same address is one person entered twice. Copy recipients, and signers of
 * a Part 11 envelope, keep one address per person.
 */
export function signerIdentityKey(signer: {
  email: string;
  name: string;
}): string {
  return JSON.stringify([
    signer.email.trim().toLowerCase(),
    signer.name.trim().replace(/\s+/g, " ").toLowerCase(),
  ]);
}

/** The addresses, lowercased, that more than one of these people use. */
export function sharedEmailAddresses(
  people: readonly { email: string }[],
): Set<string> {
  const seen = new Set<string>();
  const shared = new Set<string>();

  for (const person of people) {
    const email = person.email.trim().toLowerCase();

    if (email.length === 0) {
      continue;
    }

    if (seen.has(email)) {
      shared.add(email);
    }

    seen.add(email);
  }

  return shared;
}

/** The ids of the signers whose address another of these signers also has. */
export function signersSharingEmail(
  signers: readonly { email: string; id: string }[],
): Set<string> {
  const shared = sharedEmailAddresses(signers);

  return new Set(
    signers
      .filter((signer) => shared.has(signer.email.trim().toLowerCase()))
      .map((signer) => signer.id),
  );
}

/**
 * Two signers who share an address sign one after the other, never in the
 * same step of the signing order, so each gets their own email in turn and
 * cannot mistake the other's invitation for theirs. Returns the message
 * for the first such pair, in list order, or null. `step` is each signer's
 * step (see signing-steps.ts); copy recipients are not passed in.
 */
export function describeSharedEmailSameStep(
  signers: readonly { email: string; name: string; step: number }[],
): string | null {
  const firstAtStep = new Map<string, string>();

  for (const signer of signers) {
    const key = JSON.stringify([
      signer.email.trim().toLowerCase(),
      signer.step,
    ]);
    const earlier = firstAtStep.get(key);

    if (earlier !== undefined) {
      return sharedEmailSameStepMessage(earlier, signer.name);
    }

    firstAtStep.set(key, signer.name);
  }

  return null;
}

export function sharedEmailSameStepMessage(
  first: string,
  second: string,
): string {
  return `${first.trim()} and ${second.trim()} share an email address, so they sign one after the other. Put them in different steps of the signing order.`;
}

export const phoneFormatMessage =
  "Enter the mobile number with its country code, like +1 555 123 4567.";

/**
 * A mobile number in international form. Spaces, dashes, dots and brackets
 * are dropped, so "+1 (555) 123-4567" is saved as "+15551234567".
 */
export const phoneSchema = z
  .string()
  .trim()
  .transform((value) => value.replace(/[\s().-]/g, ""))
  .pipe(z.string().regex(/^\+[1-9]\d{7,14}$/, phoneFormatMessage));

/** Someone who receives the finished document without signing it. */
export const copyRecipientSchema = z.object({
  id: idSchema.optional(),
  name: nameSchema,
  email: emailSchema,
});

export const draftSignerSchema = z.object({
  id: idSchema.optional(),
  envelopeId: idSchema.optional(),
  name: nameSchema,
  email: emailSchema,
  signOrder: z.number().int().positive().optional(),
  // A signer, or an approver who reviews the document and approves or
  // rejects it without fields of their own. Left out means a signer.
  role: recipientRoleSchema.optional(),
  // The step of the signing order this signer is in. Signers who share a
  // step sign at the same time; see signing-steps.ts. Left out for every
  // signer, they sign one after the other in the order of the list.
  signingStep: z
    .number()
    .int()
    .positive()
    .max(MAX_SIGNERS_CEILING)
    .nullable()
    .optional(),
  // Extra checks before signing. accessCode: a string sets it, null removes
  // it, and leaving it out keeps the code already saved.
  accessCode: z.string().trim().min(4).max(64).nullable().optional(),
  requireEmailCode: z.boolean().optional(),
  // A mobile number the signing link is also texted to, when the install
  // can send texts. A number sets it, null removes it, and leaving it out
  // keeps the one already saved.
  phone: phoneSchema.nullable().optional(),
  // What the signature means, for Part 11 envelopes. Null clears it, and
  // leaving it out keeps the one already saved.
  signatureMeaning: z.enum(signatureMeanings).nullable().optional(),
});

export const signerListSchema = z
  .array(draftSignerSchema)
  .min(1)
  // The install's own limit, which can be lower, is checked when the list
  // is saved (signer-limit.ts).
  .max(MAX_SIGNERS_CEILING)
  .superRefine((signers, ctx) => {
    const people = new Set<string>();
    const signOrders = new Set<number>();

    for (const [index, signer] of signers.entries()) {
      const person = signerIdentityKey(signer);

      if (people.has(person)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: duplicateSignerEmailMessage,
          path: [index, "email"],
        });
      }

      people.add(person);

      if (signer.signOrder === undefined) {
        continue;
      }

      if (signOrders.has(signer.signOrder)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "Each signer must have a unique routing order",
          path: [index, "signOrder"],
        });
      }

      signOrders.add(signer.signOrder);
    }
  });

export const replaceSignersSchema = z
  .object({
    // Left out keeps the copy recipients already saved.
    copyRecipients: z
      .array(copyRecipientSchema)
      .max(MAX_COPY_RECIPIENTS_PER_ENVELOPE)
      .optional(),
    signers: signerListSchema,
  })
  .superRefine((value, ctx) => {
    const emails = new Set(
      value.signers.map((signer) => signer.email.toLowerCase()),
    );

    for (const [index, recipient] of (value.copyRecipients ?? []).entries()) {
      const normalizedEmail = recipient.email.toLowerCase();

      if (emails.has(normalizedEmail)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: duplicateCopyRecipientEmailMessage,
          path: ["copyRecipients", index, "email"],
        });
      }

      emails.add(normalizedEmail);
    }
  });

export const replaceSignersResponseSchema = z.object({
  copyRecipients: z.array(
    z.object({ email: emailSchema, id: idSchema, name: nameSchema }),
  ),
  envelopeId: idSchema,
  redirectPath: z.string().trim().min(1),
  signers: z.array(
    z.object({
      email: emailSchema,
      id: idSchema,
      hasAccessCode: z.boolean(),
      name: nameSchema,
      phone: z.string().nullable(),
      requireEmailCode: z.boolean(),
      role: recipientRoleSchema,
      signatureMeaning: z.enum(signatureMeanings).nullable(),
      signOrder: z.number().int().positive(),
      signingStep: z.number().int().positive(),
    }),
  ),
  updatedAt: unixTimestampSchema,
});

export const signerRecordSchema = draftSignerSchema.extend({
  status: signerStatusSchema,
  signingTokenExpiresAt: unixTimestampSchema.nullable().optional(),
  signingTokenHash: z.string().trim().length(64).nullable().optional(),
  turnStartedAt: unixTimestampSchema.nullable().optional(),
  lastNotifiedAt: unixTimestampSchema.nullable().optional(),
  lastNudgedAt: unixTimestampSchema.nullable().optional(),
  signedAt: unixTimestampSchema.nullable().optional(),
  declinedAt: unixTimestampSchema.nullable().optional(),
  declineReason: optionalTrimmedString(1000).nullable().optional(),
  createdAt: unixTimestampSchema,
  updatedAt: unixTimestampSchema,
});

export const MAX_DECLINE_REASON_LENGTH = 1000;

export const declineEnvelopeSchema = z.object({
  reason: optionalTrimmedString(
    MAX_DECLINE_REASON_LENGTH,
    "Keep the reason to 1,000 characters or fewer.",
  ),
});

export const missingCorrectedSignerFieldsMessage =
  "Provide a name, an email address, or both.";

/** Name and/or email for a signer who has not signed or declined. */
export const correctSentSignerSchema = z
  .object({
    email: emailSchema.optional(),
    name: nameSchema.optional(),
  })
  .superRefine((value, ctx) => {
    if (value.email === undefined && value.name === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: missingCorrectedSignerFieldsMessage,
      });
    }
  });

export const correctSentSignerResponseSchema = z.object({
  email: emailSchema,
  envelopeId: idSchema,
  invitationSent: z.boolean(),
  name: nameSchema,
  signerId: idSchema,
});

export type CopyRecipient = z.infer<typeof copyRecipientSchema>;
/** A copy recipient as stored: it always has an id. */
export type CopyRecipientRecord = { email: string; id: string; name: string };
export type DraftSigner = z.infer<typeof draftSignerSchema>;
export type ReplaceSignersInput = z.infer<typeof replaceSignersSchema>;
export type ReplaceSignersResponse = z.infer<
  typeof replaceSignersResponseSchema
>;
export type SignerRecord = z.infer<typeof signerRecordSchema>;
export type DeclineEnvelopeInput = z.infer<typeof declineEnvelopeSchema>;
export type CorrectSentSignerInput = z.infer<typeof correctSentSignerSchema>;
export type CorrectSentSignerResponse = z.infer<
  typeof correctSentSignerResponseSchema
>;
