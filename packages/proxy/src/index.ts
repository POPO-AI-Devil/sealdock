import type { McpTransport } from "@sealdock/core";

export const PROXY_PACKAGE_VERSION = "0.1.0";

export const SUPPORTED_PROXY_TRANSPORTS: readonly McpTransport[] = [
  "stdio",
  "streamable_http",
  "sse",
] as const;
