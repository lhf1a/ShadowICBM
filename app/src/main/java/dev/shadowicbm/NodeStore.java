package dev.shadowicbm;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.DatabaseUtils;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import com.google.gson.JsonArray;
import com.google.gson.JsonParser;

import java.util.ArrayList;
import android.content.SharedPreferences;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

final class NodeStore extends SQLiteOpenHelper {
    final SharedPreferences preferences;
    private final Context context;

    NodeStore(Context context) {
        super(context, "nodes.db", null, 8);
        this.context = context;
        preferences = context.getSharedPreferences("client", Context.MODE_PRIVATE);
    }

    @Override public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE nodes (key TEXT PRIMARY KEY, link TEXT NOT NULL)");
        db.execSQL("CREATE TABLE selection (slot INTEGER PRIMARY KEY CHECK(slot=1), node TEXT NOT NULL)");
        createLibrary(db);
        createSubscriptions(db);
        createRoutingAndGroups(db);
    }

    @Override public void onUpgrade(SQLiteDatabase db, int from, int to) {
        if (from < 2) createLibrary(db);
        if (from < 3) createSubscriptions(db);
        if (from < 4 && from >= 2) {
            db.execSQL("ALTER TABLE configs ADD COLUMN url TEXT NOT NULL DEFAULT ''");
        }
        if (from < 6) {
            rekeyNodes(db);
        }
        if (from < 7) {
            syncConfigProxies(db);
        }
        if (from < 8) {
            createRoutingAndGroups(db);
        }
    }

    private static void createRoutingAndGroups(SQLiteDatabase db) {
        db.execSQL(
                "CREATE TABLE IF NOT EXISTS route_links ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "name TEXT NOT NULL, "
                        + "url TEXT NOT NULL UNIQUE, "
                        + "policy TEXT NOT NULL, "
                        + "format TEXT NOT NULL, "
                        + "behavior TEXT NOT NULL DEFAULT '', "
                        + "enabled INTEGER NOT NULL DEFAULT 1, "
                        + "updated INTEGER NOT NULL DEFAULT 0)");
        db.execSQL(
                "CREATE TABLE IF NOT EXISTS proxy_chains ("
                        + "id TEXT PRIMARY KEY, "
                        + "name TEXT NOT NULL, "
                        + "hop_keys TEXT NOT NULL)");
        db.execSQL(
                "CREATE TABLE IF NOT EXISTS balancers ("
                        + "id TEXT PRIMARY KEY, "
                        + "name TEXT NOT NULL, "
                        + "strategy TEXT NOT NULL, "
                        + "scope TEXT NOT NULL, "
                        + "member_keys TEXT NOT NULL, "
                        + "interval_sec INTEGER NOT NULL DEFAULT 0)");
    }

    static final class RouteLink {
        final long id;
        final String name;
        final String url;
        final String policy;
        final String format;
        final String behavior;
        final boolean enabled;
        final long updated;

        RouteLink(
                long id,
                String name,
                String url,
                String policy,
                String format,
                String behavior,
                boolean enabled,
                long updated) {
            this.id = id;
            this.name = name;
            this.url = url;
            this.policy = RouteProfile.normalizeRoutePolicy(policy);
            this.format = format;
            this.behavior = behavior == null ? "" : behavior;
            this.enabled = enabled;
            this.updated = updated;
        }
    }

    List<RouteLink> routeLinks() {
        List<RouteLink> result = new ArrayList<>();
        try (Cursor c =
                getReadableDatabase()
                        .rawQuery(
                                "SELECT id,name,url,policy,format,behavior,enabled,updated FROM route_links ORDER BY id",
                                null)) {
            while (c.moveToNext()) {
                result.add(
                        new RouteLink(
                                c.getLong(0),
                                c.getString(1),
                                c.getString(2),
                                c.getString(3),
                                c.getString(4),
                                c.getString(5),
                                c.getInt(6) != 0,
                                c.getLong(7)));
            }
        }
        return result;
    }

    List<RouteLink> enabledRouteLinks() {
        List<RouteLink> result = new ArrayList<>();
        for (RouteLink link : routeLinks()) {
            if (link.enabled) result.add(link);
        }
        return result;
    }

    RouteLink saveRouteLink(
            String name, String url, String policy, String format, String behavior) {
        String cleanUrl = url.trim();
        String cleanPolicy = RouteProfile.normalizeRoutePolicy(policy);
        String cleanBehavior = behavior == null ? "" : behavior.trim();
        long now = System.currentTimeMillis();
        ContentValues values = new ContentValues();
        values.put("name", name.trim());
        values.put("url", cleanUrl);
        values.put("policy", cleanPolicy);
        values.put("format", format);
        values.put("behavior", cleanBehavior);
        values.put("enabled", 1);
        values.put("updated", now);
        SQLiteDatabase db = getWritableDatabase();
        int updated = db.update("route_links", values, "url=?", new String[] {cleanUrl});
        if (updated == 0) {
            db.insertOrThrow("route_links", null, values);
        }
        for (RouteLink link : routeLinks()) {
            if (link.url.equals(cleanUrl)) return link;
        }
        return new RouteLink(0, name.trim(), cleanUrl, cleanPolicy, format, cleanBehavior, true, now);
    }

    void updateRouteLinkPolicy(long id, String policy) {
        ContentValues values = new ContentValues();
        values.put("policy", RouteProfile.normalizeRoutePolicy(policy));
        getWritableDatabase().update("route_links", values, "id=?", new String[] {String.valueOf(id)});
    }

    void setRouteLinkEnabled(long id, boolean enabled) {
        ContentValues values = new ContentValues();
        values.put("enabled", enabled ? 1 : 0);
        getWritableDatabase().update("route_links", values, "id=?", new String[] {String.valueOf(id)});
    }

    void touchRouteLink(long id) {
        ContentValues values = new ContentValues();
        values.put("updated", System.currentTimeMillis());
        getWritableDatabase().update("route_links", values, "id=?", new String[] {String.valueOf(id)});
    }

    void removeRouteLink(long id) {
        getWritableDatabase().delete("route_links", "id=?", new String[] {String.valueOf(id)});
    }

    private static String encodeKeyList(List<String> keys) {
        JsonArray arr = new JsonArray();
        if (keys != null) {
            for (String k : keys) {
                if (k != null && !k.isEmpty()) arr.add(k);
            }
        }
        return arr.toString();
    }

    private static List<String> decodeKeyList(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null || raw.trim().isEmpty()) return out;
        try {
            JsonArray arr = JsonParser.parseString(raw).getAsJsonArray();
            for (int i = 0; i < arr.size(); i++) {
                String k = arr.get(i).getAsString();
                if (k != null && !k.isEmpty()) out.add(k);
            }
        } catch (RuntimeException ignored) {
        }
        return out;
    }

    List<TunnelTarget.ProxyChain> proxyChains() {
        List<TunnelTarget.ProxyChain> result = new ArrayList<>();
        try (Cursor c =
                getReadableDatabase()
                        .rawQuery("SELECT id,name,hop_keys FROM proxy_chains ORDER BY rowid", null)) {
            while (c.moveToNext()) {
                result.add(
                        new TunnelTarget.ProxyChain(
                                c.getString(0), c.getString(1), decodeKeyList(c.getString(2))));
            }
        }
        return result;
    }

    TunnelTarget.ProxyChain findProxyChain(String keyOrId) {
        if (keyOrId == null) return null;
        String id =
                TunnelTarget.isChainKey(keyOrId)
                        ? keyOrId.substring(TunnelTarget.CHAIN_PREFIX.length())
                        : keyOrId;
        try (Cursor c =
                getReadableDatabase()
                        .rawQuery(
                                "SELECT id,name,hop_keys FROM proxy_chains WHERE id=?",
                                new String[] {id})) {
            return c.moveToFirst()
                    ? new TunnelTarget.ProxyChain(
                            c.getString(0), c.getString(1), decodeKeyList(c.getString(2)))
                    : null;
        }
    }

    TunnelTarget.ProxyChain saveProxyChain(String existingId, String name, List<String> hopKeys) {
        List<ProxyNode> resolved = resolveChainHops(hopKeys);
        TunnelTarget.ProxyChain.validateHops(resolved);
        String id =
                existingId != null && !existingId.trim().isEmpty()
                        ? existingId.trim()
                        : UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        TunnelTarget.ProxyChain chain = new TunnelTarget.ProxyChain(id, name, hopKeys);
        String finalName = chain.name.isEmpty() ? chain.summary(resolved) : chain.name;
        ContentValues values = new ContentValues();
        values.put("id", id);
        values.put("name", finalName);
        values.put("hop_keys", encodeKeyList(hopKeys));
        SQLiteDatabase db = getWritableDatabase();
        db.insertWithOnConflict("proxy_chains", null, values, SQLiteDatabase.CONFLICT_REPLACE);
        db.execSQL("INSERT OR IGNORE INTO selection VALUES (1, ?)", new Object[] {chain.key()});
        return new TunnelTarget.ProxyChain(id, finalName, hopKeys);
    }

    void removeProxyChain(String id) {
        if (id == null) return;
        String cleanId =
                TunnelTarget.isChainKey(id) ? id.substring(TunnelTarget.CHAIN_PREFIX.length()) : id;
        String fullKey = TunnelTarget.CHAIN_PREFIX + cleanId;
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete("proxy_chains", "id=?", new String[] {cleanId});
            db.delete("selection", "node=?", new String[] {fullKey});
            ensureFallbackSelection(db);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    List<ProxyNode> resolveChainHops(List<String> hopKeys) {
        List<ProxyNode> result = new ArrayList<>();
        if (hopKeys == null) return result;
        for (String key : hopKeys) {
            ProxyNode n = findNode(key);
            if (n != null) result.add(n);
        }
        return result;
    }

    List<TunnelTarget.Balancer> balancers() {
        List<TunnelTarget.Balancer> result = new ArrayList<>();
        try (Cursor c =
                getReadableDatabase()
                        .rawQuery(
                                "SELECT id,name,strategy,scope,member_keys,interval_sec FROM balancers ORDER BY rowid",
                                null)) {
            while (c.moveToNext()) {
                result.add(
                        new TunnelTarget.Balancer(
                                c.getString(0),
                                c.getString(1),
                                c.getString(2),
                                c.getString(3),
                                decodeKeyList(c.getString(4)),
                                c.getInt(5)));
            }
        }
        return result;
    }

    TunnelTarget.Balancer findBalancer(String keyOrId) {
        if (keyOrId == null) return null;
        String id =
                TunnelTarget.isBalancerKey(keyOrId)
                        ? keyOrId.substring(TunnelTarget.BALANCER_PREFIX.length())
                        : keyOrId;
        try (Cursor c =
                getReadableDatabase()
                        .rawQuery(
                                "SELECT id,name,strategy,scope,member_keys,interval_sec FROM balancers WHERE id=?",
                                new String[] {id})) {
            return c.moveToFirst()
                    ? new TunnelTarget.Balancer(
                            c.getString(0),
                            c.getString(1),
                            c.getString(2),
                            c.getString(3),
                            decodeKeyList(c.getString(4)),
                            c.getInt(5))
                    : null;
        }
    }

    TunnelTarget.Balancer saveBalancer(
            String existingId,
            String name,
            String strategy,
            String scope,
            List<String> memberKeys,
            int intervalSec) {
        String id =
                existingId != null && !existingId.trim().isEmpty()
                        ? existingId.trim()
                        : UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String cleanName = name == null || name.trim().isEmpty() ? "Auto" : name.trim();
        TunnelTarget.Balancer balancer =
                new TunnelTarget.Balancer(id, cleanName, strategy, scope, memberKeys, intervalSec);
        ContentValues values = new ContentValues();
        values.put("id", id);
        values.put("name", balancer.name);
        values.put("strategy", balancer.strategy);
        values.put("scope", balancer.scope);
        values.put("member_keys", encodeKeyList(balancer.memberKeys));
        values.put("interval_sec", balancer.intervalSec);
        SQLiteDatabase db = getWritableDatabase();
        db.insertWithOnConflict("balancers", null, values, SQLiteDatabase.CONFLICT_REPLACE);
        db.execSQL("INSERT OR IGNORE INTO selection VALUES (1, ?)", new Object[] {balancer.key()});
        return balancer;
    }

    void removeBalancer(String id) {
        if (id == null) return;
        String cleanId =
                TunnelTarget.isBalancerKey(id)
                        ? id.substring(TunnelTarget.BALANCER_PREFIX.length())
                        : id;
        String fullKey = TunnelTarget.BALANCER_PREFIX + cleanId;
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete("balancers", "id=?", new String[] {cleanId});
            db.delete("selection", "node=?", new String[] {fullKey});
            ensureFallbackSelection(db);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    List<ProxyNode> resolveBalancerMembers(TunnelTarget.Balancer balancer) {
        if (balancer == null) return new ArrayList<>();
        if (TunnelTarget.SCOPE_LOCAL.equals(balancer.scope)) {
            return localNodes();
        }
        if (balancer.scope.startsWith(TunnelTarget.SCOPE_SUB_PREFIX)) {
            String url = balancer.scope.substring(TunnelTarget.SCOPE_SUB_PREFIX.length());
            return subscriptionNodes(url);
        }
        if (TunnelTarget.SCOPE_CUSTOM.equals(balancer.scope)) {
            List<ProxyNode> list = new ArrayList<>();
            for (String key : balancer.memberKeys) {
                ProxyNode n = findNode(key);
                if (n != null) list.add(n);
            }
            return list;
        }
        return nodes();
    }

    private static void ensureFallbackSelection(SQLiteDatabase db) {
        db.execSQL("INSERT OR IGNORE INTO selection SELECT 1,key FROM nodes ORDER BY rowid LIMIT 1");
        db.execSQL(
                "INSERT OR IGNORE INTO selection SELECT 1,'balancer:'||id FROM balancers ORDER BY rowid LIMIT 1");
        db.execSQL(
                "INSERT OR IGNORE INTO selection SELECT 1,'chain:'||id FROM proxy_chains ORDER BY rowid LIMIT 1");
    }

    private static void syncConfigProxies(SQLiteDatabase db) {
        List<String[]> configs = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT name, body, url FROM configs ORDER BY rowid", null)) {
            while (c.moveToNext()) {
                String name = c.getString(0);
                if (!name.equalsIgnoreCase(RouteProfile.DEFAULT_NAME)) {
                    configs.add(new String[] {name, c.getString(1), c.getString(2)});
                }
            }
        }
        for (String[] row : configs) {
            SubscriptionFeed feed = SubscriptionFeed.parseConfigProxies(row[1]);
            if (feed == null || feed.links.isEmpty()) continue;
            String subKey = configGroupKey(row[0], row[2]);
            String label = configGroupLabel(row[0]);
            db.execSQL(
                    "INSERT OR REPLACE INTO subscriptions VALUES (?,?)",
                    new Object[] {subKey, label});
            db.delete("subscription_nodes", "url=?", new String[] {subKey});
            for (String raw : feed.links) {
                try {
                    ProxyNode node = ProxyNode.parse(raw);
                    ContentValues values = new ContentValues();
                    values.put("key", node.key);
                    values.put("link", raw);
                    db.insertWithOnConflict("nodes", null, values, SQLiteDatabase.CONFLICT_IGNORE);
                    db.execSQL(
                            "INSERT OR IGNORE INTO subscription_nodes VALUES (?,?)",
                            new Object[] {subKey, node.key});
                    db.execSQL(
                            "INSERT OR IGNORE INTO selection VALUES (1, ?)",
                            new Object[] {node.key});
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
    }

    static String configGroupKey(String configName, String url) {
        return (url != null && !url.trim().isEmpty()) ? url.trim() : "config://" + configName;
    }

    static String configGroupLabel(String configName) {
        if (configName == null) return "";
        String trimmed = configName.trim();
        String lower = trimmed.toLowerCase(java.util.Locale.ROOT);
        if (lower.endsWith(".conf") && trimmed.length() > 5) {
            return trimmed.substring(0, trimmed.length() - 5);
        }
        if (lower.endsWith(".yaml") && trimmed.length() > 5) {
            return trimmed.substring(0, trimmed.length() - 5);
        }
        if (lower.endsWith(".yml") && trimmed.length() > 4) {
            return trimmed.substring(0, trimmed.length() - 4);
        }
        return trimmed;
    }

    private static void rekeyNodes(SQLiteDatabase db) {
        List<String[]> existing = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT key, link FROM nodes ORDER BY rowid", null)) {
            while (c.moveToNext()) existing.add(new String[] {c.getString(0), c.getString(1)});
        }
        String selectedOld = null;
        try (Cursor c = db.rawQuery("SELECT node FROM selection WHERE slot=1", null)) {
            if (c.moveToFirst()) selectedOld = c.getString(0);
        }
        List<String> localOld = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT node FROM local_nodes", null)) {
            while (c.moveToNext()) localOld.add(c.getString(0));
        }
        List<String[]> subOld = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT url, node FROM subscription_nodes", null)) {
            while (c.moveToNext()) subOld.add(new String[] {c.getString(0), c.getString(1)});
        }

        Map<String, String> keyMap = new HashMap<>();
        db.delete("selection", null, null);
        db.delete("local_nodes", null, null);
        db.delete("subscription_nodes", null, null);
        db.delete("nodes", null, null);

        for (String[] row : existing) {
            try {
                ProxyNode parsed = ProxyNode.parse(row[1]);
                keyMap.put(row[0], parsed.key);
                ContentValues values = new ContentValues();
                values.put("key", parsed.key);
                values.put("link", row[1]);
                db.insertWithOnConflict("nodes", null, values, SQLiteDatabase.CONFLICT_IGNORE);
            } catch (IllegalArgumentException ignored) {
            }
        }
        for (String old : localOld) {
            String mapped = keyMap.get(old);
            if (mapped != null) {
                db.execSQL("INSERT OR IGNORE INTO local_nodes VALUES (?)", new Object[] {mapped});
            }
        }
        for (String[] pair : subOld) {
            String mapped = keyMap.get(pair[1]);
            if (mapped != null) {
                db.execSQL(
                        "INSERT OR IGNORE INTO subscription_nodes VALUES (?,?)",
                        new Object[] {pair[0], mapped});
            }
        }
        String selectedNew = selectedOld == null ? null : keyMap.get(selectedOld);
        if (selectedNew != null) {
            db.execSQL("INSERT OR REPLACE INTO selection VALUES (1, ?)", new Object[] {selectedNew});
        } else {
            db.execSQL("INSERT OR IGNORE INTO selection SELECT 1, key FROM nodes ORDER BY rowid LIMIT 1");
        }
    }

    private static void createSubscriptions(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE subscriptions (url TEXT PRIMARY KEY, name TEXT NOT NULL)");
        db.execSQL("CREATE TABLE local_nodes (node TEXT PRIMARY KEY)");
        db.execSQL("INSERT INTO local_nodes SELECT key FROM nodes");
        db.execSQL("CREATE TABLE subscription_nodes (url TEXT NOT NULL, node TEXT NOT NULL, PRIMARY KEY(url,node))");
        db.execSQL("CREATE INDEX subscription_node ON subscription_nodes(node)");
    }

    static final class Subscription {
        final String url, name;
        Subscription(String url, String name) { this.url = url; this.name = name; }
        boolean isRemote() { return url.startsWith("http://") || url.startsWith("https://"); }
        String label() {
            if (!name.isEmpty()) return name;
            try { return SubscriptionFeed.address(url).getHost(); }
            catch (IllegalArgumentException e) { return url; }
        }
    }

    List<Subscription> subscriptions() {
        List<Subscription> list = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery("SELECT url,name FROM subscriptions ORDER BY rowid",null)) {
            while (c.moveToNext()) list.add(new Subscription(c.getString(0), c.getString(1)));
        }
        return list;
    }

    private void createLibrary(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE configs (name TEXT PRIMARY KEY, body TEXT NOT NULL, modified INTEGER NOT NULL, url TEXT NOT NULL DEFAULT '')");
        db.execSQL("INSERT INTO configs VALUES (?,?,?,?)", new Object[]{RouteProfile.DEFAULT_NAME, RouteProfile.DEFAULT_TEXT, System.currentTimeMillis(), ""});
        db.execSQL("CREATE TABLE events (id INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL)");
    }

    static final class Config {
        final String name, body, url;
        final long modified;
        Config(Cursor c) { name=c.getString(0); body=c.getString(1); modified=c.getLong(2); url=c.getString(3); }
    }
    List<Config> configs() {
        List<Config> list = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery("SELECT name,body,modified,url FROM configs ORDER BY rowid", null)) {
            while (c.moveToNext()) list.add(new Config(c));
        }
        return list;
    }
    Config activeConfig() {
        String name = preferences.getString("config", RouteProfile.DEFAULT_NAME);
        try (Cursor c = getReadableDatabase().rawQuery("SELECT name,body,modified,url FROM configs WHERE name=?", new String[]{name})) {
            if (c.moveToFirst()) return new Config(c);
        }
        return configs().get(0);
    }
    void importConfig(String name, String body) {
        importConfig(name, body, "");
    }
    void importConfig(String name, String body, String url) {
        RouteProfile.parse(body);
        if (name.equalsIgnoreCase(RouteProfile.DEFAULT_NAME))
            throw new IllegalArgumentException(context.getString(R.string.store_reserved_config_name));
        getWritableDatabase().execSQL("INSERT OR REPLACE INTO configs VALUES (?,?,?,?)",
                new Object[]{name, body, System.currentTimeMillis(), url == null ? "" : url});
    }
    void removeConfig(String name) {
        if (name.equalsIgnoreCase(RouteProfile.DEFAULT_NAME)) return;
        String url = "";
        try (Cursor c = getReadableDatabase().rawQuery("SELECT url FROM configs WHERE name=?", new String[]{name})) {
            if (c.moveToFirst()) url = c.getString(0);
        }
        getWritableDatabase().delete("configs", "name=?", new String[]{name});
        if (name.equals(preferences.getString("config", RouteProfile.DEFAULT_NAME))) {
            preferences.edit().putString("config", RouteProfile.DEFAULT_NAME).apply();
        }
        String subKey = configGroupKey(name, url);
        removeSubscription(subKey);
    }
    String exportNodes() {
        StringBuilder out = new StringBuilder();
        try (Cursor c = getReadableDatabase().rawQuery("SELECT link FROM nodes ORDER BY rowid",null)) {
            while (c.moveToNext()) out.append(c.getString(0)).append('\n');
        }
        return out.toString();
    }
    void removeNodes(String key) {
        SQLiteDatabase db=getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete("local_nodes", key == null ? null : "node=?", key == null ? null : new String[]{key});
            db.delete("subscription_nodes", key == null ? null : "node=?", key == null ? null : new String[]{key});
            if (key==null) {
                db.delete("selection",null,null);
                db.delete("nodes",null,null);
            } else {
                db.delete("selection","node=?",new String[]{key});
                db.delete("nodes","key=?",new String[]{key});
                db.execSQL("INSERT OR IGNORE INTO selection SELECT 1,key FROM nodes ORDER BY rowid LIMIT 1");
            }
            db.setTransactionSuccessful();
        } finally { db.endTransaction(); }
    }
    void log(String kind,String message) {
        SQLiteDatabase db = getWritableDatabase();
        db.execSQL("INSERT INTO events(stamp,kind,message) VALUES(?,?,?)",new Object[]{System.currentTimeMillis(),kind,message});
        db.execSQL("DELETE FROM events WHERE id <= (SELECT max(id)-500 FROM events)");
        pruneLogs();
    }
    void pruneLogs() {
        int days = preferences.getInt("retention",0);
        if (days>0) getWritableDatabase().delete("events","stamp<?",new String[]{String.valueOf(System.currentTimeMillis()-86400000L*days)});
    }
    List<String> logs(String kind) {
        pruneLogs();
        List<String> list = new ArrayList<>();
        try (Cursor c=getReadableDatabase().rawQuery("SELECT stamp,message FROM events WHERE kind=? ORDER BY id DESC",new String[]{kind})) {
            java.text.DateFormat time=java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.MEDIUM);
            while(c.moveToNext()) list.add(time.format(new java.util.Date(c.getLong(0))) + "  " + c.getString(1));
        }
        return list;
    }

    // Validate and insert in one transaction so a bad line never imports a partial list.
    int importLinks(String input) {
        if (input.length() > 128 * 1024)
            throw new IllegalArgumentException(context.getString(R.string.store_import_too_large));
        return storeLinks(java.util.Arrays.asList(input.split("\n")), null, false);
    }

    int saveSubscription(String url, String name, SubscriptionFeed feed, boolean keepSelected) {
        return storeLinks(feed.links, new Subscription(url, name), keepSelected);
    }

    private int storeLinks(List<String> links, Subscription subscription, boolean keepSelected) {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            if (subscription != null) {
                db.execSQL("INSERT OR REPLACE INTO subscriptions VALUES (?,?)", new Object[]{subscription.url,subscription.name});
                db.delete("subscription_nodes","url=?",new String[]{subscription.url});
            }
            boolean overwrite = preferences.getBoolean("overwrite", false);
            boolean rename = preferences.getBoolean("rename", false);
            Map<String, String> names = new HashMap<>();
            if (rename) for (ProxyNode existing : nodes()) names.put(existing.key, existing.name);
            int line = 0, added = 0;
            boolean hasLink = false;
            for (String raw : links) {
                line++;
                String link = raw.trim();
                if (link.isEmpty()) continue;
                hasLink = true;
                ProxyNode node;
                try { node = ProxyNode.parse(link); }
                catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException(
                            context.getString(R.string.store_line_error, line, e.getMessage()));
                }
                if (rename && (overwrite || !names.containsKey(node.key))) {
                    names.remove(node.key);
                    String name = node.name;
                    for (int copy = 2; names.containsValue(name); copy++) name = node.name + " (" + copy + ")";
                    if (!name.equals(node.name)) link = node.shareAs(name);
                    names.put(node.key, name);
                }
                ContentValues values = new ContentValues();
                values.put("key",node.key);
                values.put("link",link);
                if (db.insertWithOnConflict("nodes",null,values,SQLiteDatabase.CONFLICT_IGNORE) != -1) added++;
                else if (overwrite) {
                    db.update("nodes",values,"key=?",new String[]{node.key});
                    added++;
                }
                if (subscription == null) db.execSQL("INSERT OR IGNORE INTO local_nodes VALUES (?)",new Object[]{node.key});
                else db.execSQL("INSERT OR IGNORE INTO subscription_nodes VALUES (?,?)",new Object[]{subscription.url,node.key});
                db.execSQL("INSERT OR IGNORE INTO selection VALUES (1, ?)",new Object[]{node.key});
            }
            if (!hasLink) throw new IllegalArgumentException(context.getString(R.string.store_empty_links));
            int count = added;
            if (subscription != null) {
                if (keepSelected && DatabaseUtils.longForQuery(db,
                        "SELECT count(*) FROM selection WHERE node NOT IN (SELECT node FROM local_nodes) "
                                + "AND node NOT IN (SELECT node FROM subscription_nodes)", null) > 0) {
                    throw new IllegalArgumentException(
                            context.getString(R.string.store_sub_removed_active_node));
                }
                pruneSubscriptionNodes(db);
                count = (int) DatabaseUtils.longForQuery(db,
                        "SELECT count(*) FROM subscription_nodes WHERE url=?", new String[]{subscription.url});
            }
            db.setTransactionSuccessful();
            return count;
        } finally { db.endTransaction(); }
    }

    void removeSubscription(String url) {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete("subscriptions","url=?",new String[]{url});
            db.delete("subscription_nodes","url=?",new String[]{url});
            pruneSubscriptionNodes(db);
            db.setTransactionSuccessful();
        } finally { db.endTransaction(); }
    }

    void removeLocalNodes() {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete("local_nodes", null, null);
            pruneSubscriptionNodes(db);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    private static void pruneSubscriptionNodes(SQLiteDatabase db) {
        db.execSQL("DELETE FROM nodes WHERE key NOT IN (SELECT node FROM local_nodes) AND key NOT IN (SELECT node FROM subscription_nodes)");
        db.execSQL(
                "DELETE FROM selection WHERE node NOT LIKE 'chain:%' AND node NOT LIKE 'balancer:%' AND node NOT IN (SELECT key FROM nodes)");
        ensureFallbackSelection(db);
    }

    ProxyNode findNode(String key) {
        if (key == null) return null;
        try (Cursor c = getReadableDatabase().rawQuery("SELECT link FROM nodes WHERE key=?", new String[]{key})) {
            return c.moveToFirst() ? ProxyNode.parse(c.getString(0)) : null;
        }
    }

    String updateNode(String oldKey, String rawLink) {
        String link = rawLink.trim();
        ProxyNode updated = ProxyNode.parse(link);
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            if (DatabaseUtils.longForQuery(db, "SELECT count(*) FROM nodes WHERE key=?", new String[]{oldKey}) == 0) {
                throw new IllegalArgumentException(context.getString(R.string.store_node_missing));
            }
            if (updated.key.equals(oldKey)) {
                ContentValues values = new ContentValues();
                values.put("link", link);
                db.update("nodes", values, "key=?", new String[]{oldKey});
                db.execSQL("INSERT OR IGNORE INTO local_nodes VALUES (?)", new Object[]{updated.key});
            } else {
                if (DatabaseUtils.longForQuery(db, "SELECT count(*) FROM nodes WHERE key=?", new String[]{updated.key}) > 0) {
                    throw new IllegalArgumentException(context.getString(R.string.store_duplicate_node));
                }
                ContentValues values = new ContentValues();
                values.put("key", updated.key);
                values.put("link", link);
                db.update("nodes", values, "key=?", new String[]{oldKey});
                db.execSQL("UPDATE selection SET node=? WHERE node=?", new Object[]{updated.key, oldKey});
                db.delete("local_nodes", "node=?", new String[]{oldKey});
                db.execSQL("INSERT OR IGNORE INTO local_nodes VALUES (?)", new Object[]{updated.key});
                db.delete("subscription_nodes", "node=?", new String[]{oldKey});
                rekeyReferences(db, oldKey, updated.key);
            }
            db.setTransactionSuccessful();
            return updated.key;
        } finally {
            db.endTransaction();
        }
    }

    private static void rekeyReferences(SQLiteDatabase db, String oldKey, String newKey) {
        List<String[]> chainUpdates = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT id, hop_keys FROM proxy_chains", null)) {
            while (c.moveToNext()) {
                List<String> keys = decodeKeyList(c.getString(1));
                boolean changed = false;
                for (int i = 0; i < keys.size(); i++) {
                    if (oldKey.equals(keys.get(i))) {
                        keys.set(i, newKey);
                        changed = true;
                    }
                }
                if (changed) chainUpdates.add(new String[] {c.getString(0), encodeKeyList(keys)});
            }
        }
        for (String[] row : chainUpdates) {
            ContentValues v = new ContentValues();
            v.put("hop_keys", row[1]);
            db.update("proxy_chains", v, "id=?", new String[] {row[0]});
        }
        List<String[]> balUpdates = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT id, member_keys FROM balancers", null)) {
            while (c.moveToNext()) {
                List<String> keys = decodeKeyList(c.getString(1));
                boolean changed = false;
                for (int i = 0; i < keys.size(); i++) {
                    if (oldKey.equals(keys.get(i))) {
                        keys.set(i, newKey);
                        changed = true;
                    }
                }
                if (changed) balUpdates.add(new String[] {c.getString(0), encodeKeyList(keys)});
            }
        }
        for (String[] row : balUpdates) {
            ContentValues v = new ContentValues();
            v.put("member_keys", row[1]);
            db.update("balancers", v, "id=?", new String[] {row[0]});
        }
    }

    List<ProxyNode> nodes() {
        List<ProxyNode> result = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery("SELECT link FROM nodes ORDER BY rowid", null)) {
            while (c.moveToNext()) result.add(ProxyNode.parse(c.getString(0)));
        }
        return result;
    }

    List<ProxyNode> localNodes() {
        List<ProxyNode> result = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT n.link FROM nodes n JOIN local_nodes l ON n.key=l.node ORDER BY n.rowid", null)) {
            while (c.moveToNext()) result.add(ProxyNode.parse(c.getString(0)));
        }
        return result;
    }

    List<ProxyNode> subscriptionNodes(String url) {
        List<ProxyNode> result = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT n.link FROM nodes n JOIN subscription_nodes s ON n.key=s.node WHERE s.url=? ORDER BY n.rowid",
                new String[]{url})) {
            while (c.moveToNext()) result.add(ProxyNode.parse(c.getString(0)));
        }
        return result;
    }

    ProxyNode selected() {
        String query = "SELECT link FROM nodes JOIN selection ON nodes.key=selection.node WHERE slot=1";
        try (Cursor c = getReadableDatabase().rawQuery(query, null)) {
            return c.moveToFirst() ? ProxyNode.parse(c.getString(0)) : null;
        }
    }

    String selectedKey() {
        try (Cursor c =
                getReadableDatabase().rawQuery("SELECT node FROM selection WHERE slot=1", null)) {
            return c.moveToFirst() ? c.getString(0) : null;
        }
    }

    TunnelTarget.ResolvedTarget selectedTarget() {
        return resolveTarget(selectedKey());
    }

    TunnelTarget.ResolvedTarget resolveTarget(String key) {
        if (key == null || key.isEmpty()) return null;
        if (TunnelTarget.isChainKey(key)) {
            TunnelTarget.ProxyChain chain = findProxyChain(key);
            if (chain == null) return null;
            return TunnelTarget.ResolvedTarget.ofChain(chain, resolveChainHops(chain.hopKeys));
        }
        if (TunnelTarget.isBalancerKey(key)) {
            TunnelTarget.Balancer bal = findBalancer(key);
            if (bal == null) return null;
            return TunnelTarget.ResolvedTarget.ofBalancer(bal, resolveBalancerMembers(bal));
        }
        ProxyNode node = findNode(key);
        return node == null ? null : TunnelTarget.ResolvedTarget.ofNode(node);
    }

    void select(String key) {
        selectKey(key);
    }

    void selectKey(String key) {
        if (key == null || key.isEmpty()) return;
        SQLiteDatabase db = getWritableDatabase();
        if (TunnelTarget.isChainKey(key)) {
            String id = key.substring(TunnelTarget.CHAIN_PREFIX.length());
            db.execSQL(
                    "INSERT OR REPLACE INTO selection SELECT 1,? WHERE EXISTS (SELECT 1 FROM proxy_chains WHERE id=?)",
                    new Object[] {key, id});
        } else if (TunnelTarget.isBalancerKey(key)) {
            String id = key.substring(TunnelTarget.BALANCER_PREFIX.length());
            db.execSQL(
                    "INSERT OR REPLACE INTO selection SELECT 1,? WHERE EXISTS (SELECT 1 FROM balancers WHERE id=?)",
                    new Object[] {key, id});
        } else {
            db.execSQL(
                    "INSERT OR REPLACE INTO selection SELECT 1,? WHERE EXISTS (SELECT 1 FROM nodes WHERE key=?)",
                    new Object[] {key, key});
        }
    }
}
