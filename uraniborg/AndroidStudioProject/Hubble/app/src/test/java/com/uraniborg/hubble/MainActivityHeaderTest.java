//Copyright 2026 Uraniborg authors.
//
//Licensed under the Apache License, Version 2.0 (the "License");
//you may not use this file except in compliance with the License.
//You may obtain a copy of the License at
//
//http://www.apache.org/licenses/LICENSE-2.0
//
//Unless required by applicable law or agreed to in writing, software
//distributed under the License is distributed on an "AS IS" BASIS,
//WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//See the License for the specific language governing permissions and
//limitations under the License.

package com.uraniborg.hubble;

import static org.junit.Assert.assertEquals;

import java.util.Locale;
import org.junit.Test;

public class MainActivityHeaderTest {
  @Test
  public void formatHeader_includesSchemaVersionAndUsesAsciiDigitsInAnyLocale() {
    Locale saved = Locale.getDefault();
    try {
      Locale.setDefault(Locale.forLanguageTag("ar-EG"));
      assertEquals(
          "{ \"version\": \"" + MainActivity.VERSION + "\", \"schemaVersion\": \""
              + MainActivity.SCHEMA_VERSION + "\", \"totalPackages\": 260,\n\"packages\": [\n",
          MainActivity.formatHeader("totalPackages", 260, "packages"));
    } finally {
      Locale.setDefault(saved);
    }
  }
}
