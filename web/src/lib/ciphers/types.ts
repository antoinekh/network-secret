/**
 * The contracts the catalogue is built from.
 *
 * A `Cipher` is an interactive converter (encode/decode in the browser). An
 * `Explainer` is a documentation-only page for a format we deliberately do not
 * decode here. Both are listed in `registry.ts`, which stamps each entry with a
 * `kind` and a two-digit `index` derived from its position. The home card, nav
 * tab, route, and page are all generated from that catalogue, so adding either
 * kind is a single registry entry - no component hardcodes a format.
 */

import type { Component } from "svelte";

export type CipherStatus = "available" | "planned";

/**
 * How a format protects its secret. One field rather than separate flags, so
 * a format cannot claim to be both one-way and reversible.
 */
export type Protection =
  /** Reversible by anyone: the algorithm is public and takes no key. */
  | { type: "obfuscation" }
  /** Reversible only with the key that `keyLabel` names in the key field. */
  | { type: "encryption"; keyLabel: string }
  /** One-way: the converter offers Hash and Verify, as there is nothing to decode. */
  | { type: "hash" };

export interface CipherLink {
  /** Link text (e.g. the repo path). */
  label: string;
  /** Destination URL. */
  url: string;
  /** Short description of what's there (e.g. "Python library & CLI"). */
  note?: string;
}

export interface CipherExample {
  /** Encoded value (the format's own string, e.g. a "$9$..." secret). */
  encoded: string;
  /** Cleartext the encoded value decodes to. */
  plaintext: string;
  /** Key/master password, for keyed formats. */
  key?: string;
}

export interface CipherInfo {
  /** URL-safe identifier, e.g. "juniper9". Also the top-level path (`/juniper9`). */
  id: string;
  /** Display name, e.g. "Juniper/HPE $9$". */
  name: string;
  /** Vendor, e.g. "Juniper/HPE". */
  vendor: string;
  /** Magic prefix, e.g. "$9$". */
  magic: string;
  /** One-line description. */
  tagline: string;
  protection: Protection;
  /** "available" formats are interactive; "planned" render as a teaser. */
  status: CipherStatus;
  /** Short explanatory bullets shown on the format page. */
  notes: string[];
  /** Optional worked example used by the "try it" chips. */
  example?: CipherExample;
  /** External links: source repository, CLI tool, references. */
  links?: CipherLink[];
  /**
   * Format variants a user may choose when hashing, e.g. sha512 and sha256. The
   * first entry is the default. Omitted for formats with only one form.
   */
  variants?: { value: string; label: string }[];
}

export interface Cipher extends CipherInfo {
  /** Encode cleartext into the format's encoded string. */
  encode(plaintext: string, key?: string, variant?: string): Promise<string>;
  /** Decode an encoded string back to cleartext. */
  decode(encoded: string, key?: string): Promise<string>;
  /**
   * One-way formats only: true when `plaintext` hashes to `encoded`.
   *
   * `encode` cannot serve here. It draws a fresh random salt, so it never
   * reproduces a given hash. Verification reuses the salt carried inside
   * `encoded`.
   */
  verify?(encoded: string, plaintext: string): Promise<boolean>;
}

/** A badge shown in an explainer's header. */
export interface ExplainerBadge {
  label: string;
  tone?: "default" | "accent" | "muted";
}

/** A row in an explainer's "At a glance" table. */
export interface ExplainerFact {
  term: string;
  value: string;
  /** Render the value in the monospace font (e.g. version numbers). */
  mono?: boolean;
}

/** A "Related" link in an explainer's sidebar (always internal). */
export interface RelatedLink {
  /** Internal path, e.g. "/hash2". */
  href: string;
  label: string;
  note: string;
}

/**
 * A documentation-only page. The shared `ExplainerPage` renders the header,
 * "At a glance" facts, and related links from this metadata; `component`
 * supplies the free-form prose body (styled by `ExplainerPage`).
 */
export interface Explainer {
  /** URL-safe identifier, also the top-level path (`/hash`). */
  id: string;
  /** Display name, e.g. "Nokia hash". */
  name: string;
  /** Vendor, e.g. "Nokia SR OS". */
  vendor: string;
  /** One-line description used in the page header. */
  tagline: string;
  /** Shorter description for the catalogue card; falls back to `tagline`. */
  cardTagline?: string;
  /** Badges shown in the page header. */
  badges: ExplainerBadge[];
  /** "At a glance" fact rows. */
  facts: ExplainerFact[];
  /** "Related" sidebar links. */
  related: RelatedLink[];
  /** The prose body component (content only; layout comes from ExplainerPage). */
  component: Component;
}

/** A converter entry in the catalogue: a `Cipher` plus its computed index. */
export type ConverterEntry = Cipher & { kind: "converter"; index: string };
/** An explainer entry in the catalogue: an `Explainer` plus its computed index. */
export type ExplainerEntry = Explainer & { kind: "explainer"; index: string };
/** Any catalogue entry, discriminated by `kind`. */
export type CatalogueEntry = ConverterEntry | ExplainerEntry;
