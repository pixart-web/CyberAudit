import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import Reports from "../page";

afterEach(cleanup);
vi.mock("next/navigation", () => ({ usePathname: () => "/reports" }));

const fixtures: Record<string, unknown> = {
  "/findings?page_size=100": {
    items: [
      {
        id: "finding-1",
        title: "SMB exposed to the internet",
        category: "network",
        technical_severity: "high",
        affected_component: "fileserver01",
        simulated: false,
        source_adapter: "cyberaudit.demo_assessment",
        imported: false,
      },
      {
        id: "finding-2",
        title: "Resultado registado",
        category: "configuration",
        technical_severity: "high",
        simulated: false,
        imported: false,
      },
      {
        id: "finding-3",
        title: "Resultado importado",
        category: "configuration",
        technical_severity: "critical",
        simulated: false,
        imported: true,
      },
    ],
    total: 120,
  },
  "/agents/report_agent/ask": {
    response:
      "Um finding de rede de severidade elevada foi observado e permanece por corrigir.",
    citations: [{ source_id: "finding-2" }],
    confidence: 0.65,
    limitations: [],
  },
};

const { apiMock } = vi.hoisted(() => ({ apiMock: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: apiMock }));
apiMock.mockImplementation(
  async (path: string) => fixtures[path] ?? { items: [] },
);

function wrapper(component: React.ReactNode) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      {component}
    </QueryClientProvider>,
  );
}

test("Reports page can draft an executive summary via the real report_agent, grounded in the listed findings", async () => {
  wrapper(<Reports />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Draft Executive Summary" }),
  );
  expect(await screen.findByText(/severidade elevada/)).toBeInTheDocument();
  const [path, request] = apiMock.mock.calls.find(
    ([path]) => path === "/agents/report_agent/ask",
  )!;
  expect(path).toBe("/agents/report_agent/ask");
  expect(JSON.parse(request.body).source_ids).toEqual(["finding-2"]);
});

test("the local summary is available without the agent and simulated results cannot be sent", async () => {
  apiMock.mockClear();
  wrapper(<Reports />);
  expect(
    await screen.findByText(/3 visíveis de 3 carregados \(120 no total\)/),
  ).toBeInTheDocument();
  expect(screen.getByText(/1 de severidade alta\/crítica/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Proveniência"), {
    target: { value: "simulated" },
  });
  expect(
    screen.getByRole("link", { name: "SMB exposed to the internet" }),
  ).toBeVisible();
  expect(
    screen.queryByRole("link", { name: "Resultado registado" }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: "Draft Executive Summary" }),
  ).toBeDisabled();
  expect(apiMock).not.toHaveBeenCalledWith(
    "/agents/report_agent/ask",
    expect.anything(),
  );
});

test("a failed request is not presented as an empty successful report", async () => {
  apiMock.mockImplementation(async (path: string) => {
    if (path === "/findings?page_size=100") throw new Error("forbidden");
    return fixtures[path] ?? { items: [] };
  });
  wrapper(<Reports />);
  expect(
    await screen.findByText("Não foi possível carregar os findings."),
  ).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Draft Executive Summary" }),
  ).not.toBeInTheDocument();
});
