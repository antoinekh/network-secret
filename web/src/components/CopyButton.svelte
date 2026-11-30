<script lang="ts">
  import { onDestroy } from "svelte";

  let { text }: { text: string } = $props();

  type CopyStatus = "idle" | "copied" | "failed";
  const LABELS: Record<CopyStatus, string> = {
    idle: "Copy",
    copied: "Copied",
    failed: "Copy failed",
  };

  let status = $state<CopyStatus>("idle");
  let timer: ReturnType<typeof setTimeout> | undefined;

  function report(outcome: "copied" | "failed") {
    status = outcome;
    clearTimeout(timer);
    timer = setTimeout(() => (status = "idle"), 1300);
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      report("copied");
    } catch {
      report("failed");
    }
  }

  onDestroy(() => clearTimeout(timer));
</script>

<button
  class="copy"
  class:copied={status === "copied"}
  class:failed={status === "failed"}
  onclick={copy}
  disabled={!text}
  type="button"
>
  {LABELS[status]}
</button>

<style>
  .copy {
    font-family: var(--font-mono);
    font-size: 0.68rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    background: var(--paper-3);
    border: 1px solid var(--line-2);
    border-radius: 999px;
    padding: 0.5em 1em;
    color: var(--ink-2);
    transition:
      color 0.15s ease,
      border-color 0.15s ease,
      background 0.15s ease,
      transform 0.15s ease;
  }
  .copy:hover:not(:disabled) {
    color: var(--accent);
    border-color: var(--accent);
    transform: translateY(-1px);
  }
  .copy:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }
  .copied {
    color: #fff;
    background: var(--accent);
    border-color: var(--accent);
  }
  .failed {
    color: var(--accent-press);
    border-color: var(--accent);
  }
</style>
