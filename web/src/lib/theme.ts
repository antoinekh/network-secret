import { derived, readable, writable } from "svelte/store";

export type Theme = "light" | "dark";

/** "system" follows the OS preference until the user picks a theme. */
type ThemeChoice = Theme | "system";

const KEY = "theme";
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

function savedChoice(): ThemeChoice {
  try {
    const saved = localStorage.getItem(KEY);
    if (saved === "light" || saved === "dark") {
      return saved;
    }
  } catch {
    /* storage may be blocked; fall back to the OS preference */
  }
  return "system";
}

function queryTheme(): Theme {
  return darkQuery.matches ? "dark" : "light";
}

const choice = writable<ThemeChoice>(savedChoice());

const systemTheme = readable<Theme>(queryTheme(), (set) => {
  const onChange = () => set(queryTheme());
  darkQuery.addEventListener("change", onChange);
  return () => darkQuery.removeEventListener("change", onChange);
});

export const theme = derived([choice, systemTheme], ([$choice, $systemTheme]) =>
  $choice === "system" ? $systemTheme : $choice,
);

theme.subscribe((value) => {
  document.documentElement.dataset.theme = value;
});

export function setTheme(next: Theme): void {
  choice.set(next);
  try {
    localStorage.setItem(KEY, next);
  } catch {
    /* storage may be blocked; the theme still applies for this session */
  }
}
