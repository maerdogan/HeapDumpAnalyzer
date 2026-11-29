package org.springframework.batch.core;

public class JobInstance {
    private final String jobName;
    public JobInstance(String jobName) { this.jobName = jobName; }
    @Override public String toString() { return jobName; }
}
