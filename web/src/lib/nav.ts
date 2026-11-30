/**
 * Group the catalogue by vendor for the navigation bar.
 *
 * The bar lists one menu per vendor rather than one tab per format: with
 * ten entries a flat row no longer fits. Groups and the entries inside
 * them keep catalogue order, so the registry stays the single place that
 * decides what appears and in what sequence.
 */

import type { CatalogueEntry } from "./ciphers/types";

export interface VendorGroup {
  vendor: string;
  entries: CatalogueEntry[];
}

export function vendorGroups(entries: CatalogueEntry[]): VendorGroup[] {
  const groups: VendorGroup[] = [];
  for (const entry of entries) {
    const existing = groups.find((g) => g.vendor === entry.vendor);
    if (existing) existing.entries.push(entry);
    else groups.push({ vendor: entry.vendor, entries: [entry] });
  }
  return groups;
}

/** A gesture on a vendor menu, named after the vendor it came from. */
export type MenuEvent =
  | { type: "hover"; vendor: string }
  | { type: "leave"; vendor: string }
  | { type: "press"; vendor: string }
  | { type: "dismiss" };

/** The vendor whose menu is open after `event`, or null when all are closed. */
export function nextOpenVendor(current: string | null, event: MenuEvent): string | null {
  switch (event.type) {
    case "hover":
      return event.vendor;
    case "leave":
      // A menu opened by click or keyboard must survive the pointer leaving
      // another vendor.
      return current === event.vendor ? null : current;
    case "press":
      return current === event.vendor ? null : event.vendor;
    case "dismiss":
      return null;
  }
}
