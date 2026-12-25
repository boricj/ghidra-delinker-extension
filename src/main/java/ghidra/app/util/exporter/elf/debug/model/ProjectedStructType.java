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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Composite (struct or union) type for DWARF emission.
 *
 * <p>Fields are populated after construction via {@link #addField} to support
 * recursive struct references (e.g. a linked-list node that contains a pointer
 * to itself): the forward-declaration is registered in the type cache before
 * resolving field types, so re-entrant resolution finds the cached instance.
 *
 * <p>Note: the canonical form uses only the type name, so two distinct struct
 * types with the same name in different translation units will be conflated.
 */
public final class ProjectedStructType implements ProjectedType {

	private final String name;
	private final int byteSize;
	private final CompositeKind kind;
	private final List<ProjectedStructField> fields;

	public ProjectedStructType(String name, int byteSize, CompositeKind kind) {
		this.name = Objects.requireNonNull(name, "name cannot be null");
		this.byteSize = byteSize;
		this.kind = Objects.requireNonNull(kind, "kind cannot be null");
		this.fields = new ArrayList<>();
	}

	/** Called by TypeResolver after forward-declaration to populate fields. */
	public void addField(ProjectedStructField field) {
		fields.add(Objects.requireNonNull(field));
	}

	@Override
	public String getDisplayName() {
		return (kind == CompositeKind.STRUCT ? "struct " : "union ") + name;
	}

	public String getName() {
		return name;
	}

	public int getByteSize() {
		return byteSize;
	}

	public CompositeKind getKind() {
		return kind;
	}

	public List<ProjectedStructField> getFields() {
		return Collections.unmodifiableList(fields);
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof ProjectedStructType other)) {
			return false;
		}
		return name.equals(other.name) && kind == other.kind;
	}

	@Override
	public int hashCode() {
		return Objects.hash(name, kind);
	}

	@Override
	public String toString() {
		return String.format("ProjectedStructType(%s %s)", kind, name);
	}
}
