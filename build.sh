#!/bin/sh
# Builds target/heap-analyzer.war with javac and jar alone (JDK 17+), no Maven needed.
# JAVA_HOME and SERVLET_API (a Jakarta Servlet 6 jar, such as Tomcat 10.1's lib/servlet-api.jar) may be set from outside.
set -e
cd "$(dirname "$0")"
JAVA_HOME=${JAVA_HOME:-/data/tomcats/java/jdk-17.0.21}
SERVLET_API=${SERVLET_API:-/data/tomcats/tc-server-10.1.61/tc-runtimes/tc-runtime-10.1.61.A/lib/servlet-api.jar}
rm -rf target/classes target/war target/heap-analyzer.war
mkdir -p target/classes target/war/WEB-INF/classes
"$JAVA_HOME/bin/javac" --release 17 -encoding UTF-8 -nowarn -cp "$SERVLET_API" -d target/classes $(find src/main/java -name '*.java')
cp -r src/main/webapp/. target/war/
cp -r target/classes/. target/war/WEB-INF/classes/
(cd target/war && "$JAVA_HOME/bin/jar" --create --file ../heap-analyzer.war .)
# test dump generators (not part of the WAR): fixture.HeapFixture, fixture.HprofWriter
rm -rf target/test && mkdir -p target/test
"$JAVA_HOME/bin/javac" --release 17 -encoding UTF-8 -nowarn -d target/test $(find src/test/java -name '*.java')
echo "target/heap-analyzer.war"
