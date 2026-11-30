import { describe, expect, it, vi } from "vitest";
import { catalogue } from "./ciphers/registry";
import { nextOpenVendor, vendorGroups } from "./nav";

// Importing the catalogue pulls in the explainer components, which use the
// `link` action from `./router`. That module reads `window.location` at
// import time, which doesn't exist in vitest's node environment. Stub it out;
// this test only cares about the catalogue's data, never navigation. vi.mock
// calls are hoisted above imports, so this applies before the import above
// resolves the router module transitively.
vi.mock("./router", () => ({
  path: { subscribe: () => () => {} },
  navigate: () => {},
  link: () => ({ destroy() {} }),
}));

describe("vendorGroups", () => {
  it("covers every catalogue entry exactly once", () => {
    const grouped = vendorGroups(catalogue).flatMap((g) => g.entries);
    expect(grouped.map((e) => e.id).sort()).toEqual(
      catalogue.map((e) => e.id).sort(),
    );
  });

  it("keeps catalogue order for the groups and inside them", () => {
    const groups = vendorGroups(catalogue);
    expect(groups.map((g) => g.vendor)).toEqual([
      "Juniper/HPE",
      "Nokia SR OS",
      "Cisco IOS",
    ]);
    expect(groups[0].entries.map((e) => e.id)).toEqual([
      "juniper9",
      "juniper8",
      "juniper-encrypted-password",
    ]);
    expect(groups[1].entries.map((e) => e.id)).toEqual([
      "nokia-custom-hash",
      "nokia-sros-password",
      "hash",
      "hash2",
      "hash3",
    ]);
    expect(groups[2].entries.map((e) => e.id)).toEqual([
      "cisco-type6",
      "cisco-type7",
      "cisco-type8",
      "cisco-type9",
    ]);
  });

  it("puts all five Nokia entries in one group", () => {
    const nokia = vendorGroups(catalogue).find((g) => g.vendor === "Nokia SR OS");
    expect(nokia?.entries).toHaveLength(5);
  });

  it("puts all four Cisco entries in one group", () => {
    const cisco = vendorGroups(catalogue).find((g) => g.vendor === "Cisco IOS");
    expect(cisco?.entries).toHaveLength(4);
  });
});

describe("nextOpenVendor", () => {
  it("opens a vendor's menu on press from closed", () => {
    expect(nextOpenVendor(null, { type: "press", vendor: "Cisco IOS" })).toBe("Cisco IOS");
  });

  it("closes the vendor's own menu when pressed again", () => {
    expect(nextOpenVendor("Cisco IOS", { type: "press", vendor: "Cisco IOS" })).toBeNull();
  });

  it("switches straight to a different vendor on press", () => {
    expect(nextOpenVendor("Juniper/HPE", { type: "press", vendor: "Cisco IOS" })).toBe("Cisco IOS");
  });

  it("opens the hovered vendor's menu", () => {
    expect(nextOpenVendor(null, { type: "hover", vendor: "Cisco IOS" })).toBe("Cisco IOS");
  });

  it("closes the vendor's own menu when the pointer leaves it", () => {
    expect(nextOpenVendor("Cisco IOS", { type: "leave", vendor: "Cisco IOS" })).toBeNull();
  });

  it("keeps another vendor's menu open when the pointer leaves", () => {
    expect(nextOpenVendor("Cisco IOS", { type: "leave", vendor: "Juniper/HPE" })).toBe("Cisco IOS");
  });

  it("closes any menu on dismiss", () => {
    expect(nextOpenVendor("Cisco IOS", { type: "dismiss" })).toBeNull();
  });
});
