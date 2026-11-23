import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "ARTEX Workbench",
  version: packageJson.version,
  copyright: `© ${currentYear}, ARTEX Workbench.`,
  meta: {
    title: "ARTEX — Autonomous Pentest Console",
    description: "LLM-driven autonomous penetration testing system",
  },
};
