import { lazy, Suspense } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Spinner } from "@/components/common";
import { AppShell } from "@/components/layout/AppShell";
import HomePage from "@/pages/HomePage";
import PlannedPage from "@/pages/PlannedPage";

// Chart-heavy pages are loaded on demand to keep the first load small.
import ScannerPage from "@/pages/ScannerPage";
const ResultsPage = lazy(() => import("@/pages/ResultsPage"));
const DashboardPage = lazy(() => import("@/pages/DashboardPage"));
const HistoryPage = lazy(() => import("@/pages/HistoryPage"));
const ModelsPage = lazy(() => import("@/pages/ModelsPage"));
const SanitizePage = lazy(() => import("@/pages/SanitizePage"));
const ApkPage = lazy(() => import("@/pages/ApkPage"));
const ScamPage = lazy(() => import("@/pages/ScamPage"));

export default function App() {
  return (
    <BrowserRouter>
      <Suspense fallback={<Spinner />}>
        <Routes>
          <Route element={<AppShell />}>
            <Route index element={<HomePage />} />
            <Route path="scan" element={<ScannerPage />} />
            <Route path="results/:id" element={<ResultsPage />} />
            <Route path="dashboard" element={<DashboardPage />} />
            <Route path="history" element={<HistoryPage />} />
            <Route path="models" element={<ModelsPage />} />
            <Route path="sanitize/:id?" element={<SanitizePage />} />
            <Route path="apk/:id?" element={<ApkPage />} />
            <Route path="scam" element={<ScamPage />} />
            <Route path="*" element={<PlannedPage title="Page not found" phase="—" description="This page does not exist." />} />
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
