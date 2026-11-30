/** The lifecycle of one converter run: idle, then running, then succeeded or failed. */

export type RunState =
  | { status: "idle" }
  | { status: "running"; id: number }
  | { status: "succeeded"; value: string }
  | { status: "failed"; message: string };

export type Running = Extract<RunState, { status: "running" }>;

export type RunOutcome = { ok: true; value: string } | { ok: false; message: string };

export const IDLE: RunState = { status: "idle" };

let lastId = 0;

export function start(): Running {
  lastId += 1;
  return { status: "running", id: lastId };
}

export function settle(current: RunState, id: number, outcome: RunOutcome): RunState {
  // A slow hash can finish after the user reset or restarted the run, and
  // its outcome then belongs to inputs no longer on screen.
  if (current.status !== "running" || current.id !== id) return current;
  return outcome.ok
    ? { status: "succeeded", value: outcome.value }
    : { status: "failed", message: outcome.message };
}
