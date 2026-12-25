/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.exporter.elf.debug;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

import java.util.List;

import org.junit.Test;

import ghidra.app.util.exporter.elf.debug.model.ProjectedArrayType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedBaseType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedBaseType.Encoding;
import ghidra.app.util.exporter.elf.debug.model.ProjectedType;

public class SemanticProjectionDebugSectionProviderTest {
	@Test
	public void testFlattenMultidimensionalArrayEncoding() {
		ProjectedType intType = new ProjectedBaseType("int", Encoding.SIGNED, 4);
		ProjectedArrayType nestedArrayType =
			new ProjectedArrayType(new ProjectedArrayType(intType, 4), 3);

		assertEquals(List.of(2, 3),
			SemanticProjectionDebugSectionProvider.getArrayUpperBounds(nestedArrayType));
		assertSame(intType,
			SemanticProjectionDebugSectionProvider.getInnermostArrayElementType(nestedArrayType));
	}
}
