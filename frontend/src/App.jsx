import { BrowserRouter, Routes, Route } from "react-router-dom";
import Layout from "./components/Layout";
import Overview from "./pages/Overview";
import Alerts from "./pages/Alerts";
import AlertDetail from "./pages/AlertDetail";
import IocExplorer from "./pages/IocExplorer";
import HoneypotMatches from "./pages/HoneypotMatches";
import Blocks from "./pages/Blocks";
import Allowlist from "./pages/Allowlist";
import Sources from "./pages/Sources";
import Settings from "./pages/Settings";

export default function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/alerts/:id" element={<AlertDetail />} />
          <Route path="/iocs" element={<IocExplorer />} />
          <Route path="/honeypot" element={<HoneypotMatches />} />
          <Route path="/blocks" element={<Blocks />} />
          <Route path="/allowlist" element={<Allowlist />} />
          <Route path="/sources" element={<Sources />} />
          <Route path="/settings" element={<Settings />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}
