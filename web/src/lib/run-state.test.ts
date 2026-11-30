import { describe, expect, it } from "vitest";
import { IDLE, settle, start } from "./run-state";

describe("run state", () => {
  it("settles a running run with its success value", () => {
    const run = start();
    expect(settle(run, run.id, { ok: true, value: "secret" })).toEqual({
      status: "succeeded",
      value: "secret",
    });
  });

  it("settles a running run with its failure message", () => {
    const run = start();
    expect(settle(run, run.id, { ok: false, message: "bad prefix" })).toEqual({
      status: "failed",
      message: "bad prefix",
    });
  });

  it("drops the outcome of a run that was reset while it ran", () => {
    const run = start();
    expect(settle(IDLE, run.id, { ok: true, value: "Match" })).toBe(IDLE);
  });

  it("drops the outcome of a run that a newer run replaced", () => {
    const older = start();
    const newer = start();
    expect(settle(newer, older.id, { ok: true, value: "old" })).toBe(newer);
    expect(settle(newer, newer.id, { ok: true, value: "new" })).toEqual({
      status: "succeeded",
      value: "new",
    });
  });

  it("keeps the first outcome when a run settles twice", () => {
    const run = start();
    const done = settle(run, run.id, { ok: true, value: "first" });
    expect(settle(done, run.id, { ok: false, message: "second" })).toBe(done);
  });
});
