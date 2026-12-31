import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, isApiError, resolveTarget, type ApiResponse } from "../api/client.js";
import { getConfigError, getFirewallEntries, resolveFirewall } from "../config/firewalls.js";
import { KEEP_SECRET, explainFailure, setupSteps, whereToConfigure } from "../config/setup-help.js";

const CHECK_TIMEOUT_MS = 15_000;

/** The request itself may take minutes; a first check shouldn't. */
async function withTimeout(request: Promise<ApiResponse>): Promise<ApiResponse> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<ApiResponse>((resolve) => {
    timer = setTimeout(() => resolve({ success: false, error: `No answer within ${CHECK_TIMEOUT_MS / 1000} seconds` }), CHECK_TIMEOUT_MS);
  });
  return Promise.race([request, timeout]).finally(() => clearTimeout(timer));
}

async function check(name: string | undefined, host: string) {
  const target = resolveTarget(name);
  const result = isApiError(target)
    ? target
    : await withTimeout(executeOpCommand("<show><system><info></info></system></show>", target));
  const label = { ...(name && { name }), host };
  const system = result.data?.system;
  if (!result.success || !system) {
    const error = result.success ? "The answer is not PAN-OS system information" : (result.error ?? "Unknown error");
    return { ...label, connected: false as const, error, what_to_do: explainFailure(error) };
  }
  const model = String(system.model ?? "");
  return {
    ...label,
    connected: true as const,
    hostname: String(system.hostname ?? name ?? host),
    model,
    version: String(system["sw-version"] ?? ""),
    panorama: /^(panorama|M-\d)/i.test(model),
  };
}

function suggestions(firewall?: string, panorama?: string): string[] {
  return [
    ...(firewall
      ? [
          `Which rules on ${firewall} let traffic in from the internet?`,
          `What did ${firewall} block recently, and why?`,
          `Are there critical threats in the logs of ${firewall}?`,
          `Which licenses on ${firewall} expire soon?`,
        ]
      : []),
    ...(panorama
      ? [
          `Which firewalls does ${panorama} manage, and are they all connected?`,
          `Which device groups are on ${panorama}, and what pre-rules do they have?`,
          "Do all managed firewalls run the same software version?",
        ]
      : []),
  ];
}

async function getStarted() {
  const configError = getConfigError();
  if (configError) {
    return { ready: false, problem: configError, steps: ["Correct the file in an editor, then start a new session."], keep_secret: KEEP_SECRET };
  }

  const entries: Array<{ name?: string; host: string }> = getFirewallEntries().map(({ name, host }) => ({ name, host }));
  if (entries.length === 0) {
    const env = resolveFirewall();
    if (!env) {
      return { ready: false, problem: "No firewall is configured yet.", steps: setupSteps(), keep_secret: KEEP_SECRET, then: "Call get_started again." };
    }
    entries.push({ host: env.host });
  }

  const firewalls = await Promise.all(entries.map(({ name, host }) => check(name, host)));
  const connected = firewalls.filter((f) => f.connected);
  if (connected.length === 0) {
    return {
      ready: false,
      problem: firewalls.length === 1 ? "The firewall is configured, but the connection failed." : "None of the configured firewalls answered.",
      firewalls,
      steps: ["Fix the problem described in what_to_do. The settings are here:", ...whereToConfigure()],
      keep_secret: KEEP_SECRET,
      then: "Call get_started again.",
    };
  }
  return {
    ready: true,
    firewalls,
    changes:
      "Whether changes are possible depends on the admin account behind the API key. A configuration change is only staged at first and reaches live traffic after a commit. Commands sent with run_op_command can take effect at once. Get the user's confirmation before either.",
    try_asking: suggestions(connected.find((f) => !f.panorama)?.hostname, connected.find((f) => f.panorama)?.hostname),
  };
}

export function registerStartTools(server: McpServer) {
  server.registerTool(
    "get_started",
    {
      title: "Get Started",
      description:
        "[READ-ONLY] Checks the setup and the connection to every configured firewall, says what to do next, and suggests first questions. Use it on first use, when someone asks what this server can do, and when another tool reports missing settings or a failed connection.",
      inputSchema: z.object({}),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async () => ({ content: [{ type: "text" as const, text: JSON.stringify(await getStarted(), null, 2) }] }),
  );

  server.registerPrompt(
    "get-started",
    { title: "Get started with Palo PanOS", description: "Checks the setup and shows what you can ask" },
    () => ({
      messages: [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: "Help me get started with Palo PanOS: call get_started and guide me through the result step by step, in my language.",
          },
        },
      ],
    }),
  );
}
