import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import CoveragePage from "../page";

const { apiMock } = vi.hoisted(() => ({ apiMock: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: apiMock }));
vi.mock("@/components/shell", () => ({
  Shell: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}));

const summary = { overall: 75, by_category: { inventory: 75 }, stale: 0, blocked: 1 };

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><CoveragePage /></QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  apiMock.mockReset();
});

test("renders recorded coverage and links to the affected asset", async () => {
  apiMock.mockImplementation(async (path: string) => path.endsWith("/summary") ? summary : {
    items: [{ id: "record-1", asset_id: "asset-1", assessment_category: "inventory", coverage_score: 75, status: "blocked", blocked_reason: "Âmbito expirado" }],
  });
  renderPage();
  expect(await screen.findByText("Cobertura global")).toBeVisible();
  expect(screen.getByText(/inventory: 75\s*%/)).toBeVisible();
  expect(screen.getByText("Âmbito expirado")).toBeVisible();
  expect(screen.getByRole("link", { name: "Ativo asset-1" })).toHaveAttribute("href", "/assets/asset-1");
});

test("distinguishes no records from an error loading the data", async () => {
  apiMock.mockImplementation(async (path: string) => path.endsWith("/summary") ? summary : { items: [] });
  const first = renderPage();
  expect(await screen.findByText("Ainda não há registos de cobertura.")).toBeVisible();
  first.unmount();
  apiMock.mockImplementation(async (path: string) => {
    if (path.endsWith("/summary")) throw new Error("forbidden");
    return { items: [] };
  });
  renderPage();
  expect(await screen.findByText("Não foi possível carregar a cobertura.")).toBeVisible();
  expect(screen.queryByText("Ainda não há registos de cobertura.")).not.toBeInTheDocument();
});
