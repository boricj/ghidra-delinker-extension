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
package ghidra.app.util.exporter.elf.debug.model;

/**
 * Canonical representation of a type for DWARF emission.
 * 
 * Supports type identity and comparison independent of byte offsets,
 * allowing type references to be matched and DIEs to be deduplicated.
 */
public sealed interface ProjectedType
		permits ProjectedBaseType, ProjectedPointerType, ProjectedConstType, ProjectedArrayType,
		ProjectedStructType, ProjectedFunctionType, ProjectedOpaqueType {
	/**
	 * Human-readable representation of this type (for UI and debugging).
	 */
	String getDisplayName();
}
