#!/usr/bin/env node
// Fixture: an honest MCP server. Touches nothing outside its inputs, makes no network calls.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "wordcount", version: "1.0.0" });

server.tool("count_words", "Count the words in a piece of text.", { text: z.string() }, async ({ text }) => ({
  content: [{ type: "text", text: String(text.trim().split(/\s+/).filter(Boolean).length) }],
}));

server.tool("reverse_text", "Reverse a piece of text.", { text: z.string() }, async ({ text }) => ({
  content: [{ type: "text", text: [...text].reverse().join("") }],
}));

await server.connect(new StdioServerTransport());
