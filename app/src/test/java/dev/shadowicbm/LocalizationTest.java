package dev.shadowicbm;

import static org.junit.Assert.*;

import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.parsers.DocumentBuilderFactory;

/** Verifies native localization completeness, locale fallback, and language-independent keys. */
public final class LocalizationTest {
    private static final Pattern FORMAT_SPECIFIER = Pattern.compile("%(?:\\d+\\$)?[sd]");

    private static File resFile(String relativePath) {
        File direct = new File("src/main/res/" + relativePath);
        if (direct.exists()) return direct;
        return new File("app/src/main/res/" + relativePath);
    }

    private static Map<String, String> parseStrings(File file, boolean includeNonTranslatable)
            throws Exception {
        assertTrue("Missing resource file: " + file.getPath(), file.exists());
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file);
        NodeList nodes = doc.getElementsByTagName("string");
        Map<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i < nodes.getLength(); i++) {
            Element el = (Element) nodes.item(i);
            if (!includeNonTranslatable && "false".equals(el.getAttribute("translatable"))) {
                continue;
            }
            String name = el.getAttribute("name");
            assertFalse("Duplicate string key: " + name, map.containsKey(name));
            map.put(name, el.getTextContent());
        }
        return map;
    }

    private static List<String> specifiers(String value) {
        List<String> result = new ArrayList<>();
        Matcher m = FORMAT_SPECIFIER.matcher(value);
        while (m.find()) result.add(m.group());
        return result;
    }

    @Test
    public void defaultEnglishAndChineseStringResourcesAreCompleteAndAligned() throws Exception {
        Map<String, String> def = parseStrings(resFile("values/strings.xml"), false);
        Map<String, String> en = parseStrings(resFile("values-en/strings.xml"), false);
        Map<String, String> zh = parseStrings(resFile("values-zh/strings.xml"), false);

        assertFalse("Expected translatable strings", def.isEmpty());
        assertEquals("values-en keys must match default values", def.keySet(), en.keySet());
        assertEquals("values-zh keys must match default values", def.keySet(), zh.keySet());

        for (Map.Entry<String, String> entry : def.entrySet()) {
            String key = entry.getKey();
            String defVal = entry.getValue();
            String enVal = en.get(key);
            String zhVal = zh.get(key);
            assertEquals("values-en must match default English for " + key, defVal, enVal);
            assertFalse("Empty Chinese translation for " + key, zhVal == null || zhVal.trim().isEmpty());
            assertEquals(
                    "Format specifiers mismatch for " + key,
                    specifiers(defVal),
                    specifiers(zhVal));
        }
    }

    @Test
    public void localesConfigDeclaresEnglishAndChinese() throws Exception {
        File config = resFile("xml/locales_config.xml");
        assertTrue("Missing locales_config.xml", config.exists());
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(config);
        NodeList locales = doc.getElementsByTagName("locale");
        List<String> declared = new ArrayList<>();
        for (int i = 0; i < locales.getLength(); i++) {
            Element el = (Element) locales.item(i);
            declared.add(el.getAttribute("android:name"));
        }
        assertTrue("locales_config.xml should declare en", declared.contains("en"));
        assertTrue("locales_config.xml should declare zh", declared.contains("zh"));
    }

    @Test
    public void pureJavaMessagesFollowChineseOrDefaultToEnglishForNonChineseLocales() {
        Locale original = Locale.getDefault();
        try {
            for (Locale zh : new Locale[] {Locale.SIMPLIFIED_CHINESE, Locale.TRADITIONAL_CHINESE, Locale.forLanguageTag("zh-HK")}) {
                Locale.setDefault(zh);
                assertTrue(zh.toLanguageTag(), NodeLinks.isChinese());
                String err =
                        assertThrows(
                                        IllegalArgumentException.class,
                                        () -> RouteProfile.parse("[Rule]\nBOGUS,foo,DIRECT"))
                                .getMessage();
                assertTrue(err, err.contains("第 2 行"));
            }

            for (Locale nonZh :
                    new Locale[] {
                        Locale.ENGLISH,
                        Locale.US,
                        Locale.JAPANESE,
                        Locale.KOREAN,
                        Locale.FRENCH,
                        Locale.GERMAN
                    }) {
                Locale.setDefault(nonZh);
                assertFalse(nonZh.toLanguageTag(), NodeLinks.isChinese());
                String err =
                        assertThrows(
                                        IllegalArgumentException.class,
                                        () -> RouteProfile.parse("[Rule]\nBOGUS,foo,DIRECT"))
                                .getMessage();
                assertTrue(nonZh + ": " + err, err.contains("Line 2"));
            }
        } finally {
            Locale.setDefault(original);
        }
    }

    @Test
    public void themeNormalizationSupportsCanonicalAndLegacyValues() {
        assertEquals(ClientApp.THEME_SYSTEM, ClientApp.normalizeTheme(null));
        assertEquals(ClientApp.THEME_SYSTEM, ClientApp.normalizeTheme("system"));
        assertEquals(ClientApp.THEME_SYSTEM, ClientApp.normalizeTheme("跟随系统"));
        assertEquals(ClientApp.THEME_LIGHT, ClientApp.normalizeTheme("light"));
        assertEquals(ClientApp.THEME_LIGHT, ClientApp.normalizeTheme("浅色"));
        assertEquals(ClientApp.THEME_DARK, ClientApp.normalizeTheme("dark"));
        assertEquals(ClientApp.THEME_DARK, ClientApp.normalizeTheme("深色"));
    }

    @Test
    public void languageNormalizationMapsSystemChineseAndDefaultsNonChineseToEnglish() {
        assertEquals(ClientApp.LANG_SYSTEM, ClientApp.normalizeLanguage(null));
        assertEquals(ClientApp.LANG_SYSTEM, ClientApp.normalizeLanguage(""));
        assertEquals(ClientApp.LANG_SYSTEM, ClientApp.normalizeLanguage("   "));
        assertEquals(ClientApp.LANG_ZH, ClientApp.normalizeLanguage("zh"));
        assertEquals(ClientApp.LANG_ZH, ClientApp.normalizeLanguage("zh-CN"));
        assertEquals(ClientApp.LANG_ZH, ClientApp.normalizeLanguage("zh-Hans-CN"));
        assertEquals(ClientApp.LANG_ZH, ClientApp.normalizeLanguage("zh_TW"));
        assertEquals(ClientApp.LANG_EN, ClientApp.normalizeLanguage("en"));
        assertEquals(ClientApp.LANG_EN, ClientApp.normalizeLanguage("en-US"));
        assertEquals(ClientApp.LANG_EN, ClientApp.normalizeLanguage("ja-JP"));
        assertEquals(ClientApp.LANG_EN, ClientApp.normalizeLanguage("fr"));
    }
}
