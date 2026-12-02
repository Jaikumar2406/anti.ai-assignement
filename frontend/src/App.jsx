import { BrowserRouter, Routes, Route } from "react-router-dom";
import Layout from "./components/Layout";
import Landing from "./pages/Landing";
import Overview from "./pages/Overview";
import Alerts from "./pages/Alerts";
import AlertDetail from "./pages/AlertDetail";
import IocExplorer from "./pages/IocExplorer";
import HoneypotMatches from "./pages/HoneypotMatches";
import Blocks from "./pages/Blocks";
import Allowlist from "./pages/Allowlist";
import Sources from "./pages/Sources";
import Settings from "./pages/Settings";

const withLayout = (page) => <Layout>{page}</Layout>;

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/dashboard" element={withLayout(<Overview />)} />
        <Route path="/alerts" element={withLayout(<Alerts />)} />
        <Route path="/alerts/:id" element={withLayout(<AlertDetail />)} />
        <Route path="/iocs" element={withLayout(<IocExplorer />)} />
        <Route path="/honeypot" element={withLayout(<HoneypotMatches />)} />
        <Route path="/blocks" element={withLayout(<Blocks />)} />
        <Route path="/allowlist" element={withLayout(<Allowlist />)} />
        <Route path="/sources" element={withLayout(<Sources />)} />
        <Route path="/settings" element={withLayout(<Settings />)} />
      </Routes>
    </BrowserRouter>
  );
}
