package io.heapanalyzer;

import java.util.regex.Pattern;

/** Hides the values inside SQL taken from a heap dump: quoted literals and numbers become ?, the statement's shape stays. */
final class Mask {
    private Mask() {}

    private static final Pattern QUOTED = Pattern.compile("'(?:[^']|'')*'");
    private static final Pattern NUMBER = Pattern.compile("(?<![\\w.])-?\\d+(?:\\.\\d+)?(?![\\w.])");

    static String sql(String s) {
        return NUMBER.matcher(QUOTED.matcher(s).replaceAll("?")).replaceAll("?");
    }

    private static final Pattern USERINFO = Pattern.compile("(?<=://)[^/@\\s]+@");
    private static final Pattern PARAM = Pattern.compile("([?&;][^=&#;]+)=[^&#;]*");

    /** A URL with its user and password always hidden; with values, also the query parameter values (they may hold tokens). */
    static String url(String s, boolean values) {
        String u = USERINFO.matcher(s).replaceAll("***@");
        return values ? PARAM.matcher(u).replaceAll("$1=?") : u;
    }
}
